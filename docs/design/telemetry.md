# Telemetry: how well the VPN works, and how hard the network fights it

Status: see Phases. It builds on
`docs/design/jumpers.md` (the poll, the health loop) and `docs/design/transports.md` (`plain`, `awg`, `tls`, `auto`). Keep this file updated when the implementation diverges.

## Why
- Enabling `awg` made downloads and uploads much faster. Most likely DPI throttles plain WireGuard, but that is a
  guess. We want it as a graph, per transport and per network.
- With jumpers, exits and two managed clients live, we have no view of the quality users actually get.

## Goals and non-goals
- **Aggregate only.** The server keeps histograms and counters labelled by jumper, transport, OS and network (ASN).
  It never stores a peer, user or IP with a value.
- **Opt-in** on clients. Until the user agrees, nothing is even collected. Exits send no Tier 1: exit mode has no health
  pings.
- **No third-party hosts.** As in the health loop, the client only probes our own jumpers and coordinator.
- **No scheduled speed tests on users' links.** They cost the user data and are noisy.
- Not a replacement for the existing peer metrics (`internal/adapters/metrics.go`), which stay as they are.

## Transport of the data: the poll
Managed clients already send a signed `POST /api/v1/client/poll` to the coordinator every 30 s
(`pkg/wgpclient/run.go`, `pollInterval`), directly and never through the VPN. The report rides on it:

```go
// PollRequest gains one optional field; old clients and opted-out clients leave it nil.
type PollRequest struct {
	Version string
	Stats   *Stats `json:",omitempty"`
}
```

No new endpoint, no new auth, no client-side storage. A report covers the window since the previous poll. If a poll
fails, the client drops that window rather than queueing it (a queue could later reveal where the client was offline),
and the next window too, because the host was offline in part of it.

## What the client collects

### Tier 1: passive (every poll, once the user opted in)
All of it comes from what the client already does (`pkg/wgpclient/quality.go`). The health loop pings `JumperIp` through
the tunnel every 5 s, and `auto` already decides when to move to the next transport. `Stats` holds `Os`, `AutoMoves`
and one `LinkStats` **per jumper and transport used in the window**: a window can span a failover, and the failures must
not count against the transport the client moved to.

| `LinkStats` field | Source | Tells us |
|---|---|---|
| `RttMs []float64` | the answered health pings (about 6 per window), without a session's first, which includes the handshake | quality inside the tunnel |
| `PingsSent`, `PingsLost` | the health pings while the session was up | loss inside the tunnel; also the connected time (5 s each) |
| `ControlMs` | a TCP connect to the jumper's `tls` port beside the tunnel, once per window; absent when it offers no `tls` | the path without the VPN: one round trip, like a ping |
| `ControlFailed` | the same connect failing | the jumper is unreachable outright, not just its VPN |
| `Connects`, `ConnectsFailed` | new sessions that answered a ping, or never did before failover or `auto` moved on | whether the tunnel comes up at all |
| `Sessions []SessionStats` | sessions that ended: `Seconds`, `Bytes`, `Reason` (`ping` = died, `switch` = left while working) | flow kills and volume caps |
| `PeakRxBps`, `PeakTxBps` | the biggest rate between two pings, bits per second; only when the window moved at least 1 MB | throughput without a speed test |

`AutoMoves` (`From`, `To`): each time `auto` moved on, the most direct "this transport is blocked here" signal.

- The control sends no TLS hello: a TLS name every 30 s beside the VPN would only help a censor link the two.
- There is no connect time: pings are 5 s apart, so it would measure the phase of the ping loop.
- A stop of the tunnel is not reported, no poll follows it. So lengths of ended sessions are biased: use deaths per
  connected hour.
- After a gap of a minute between pings (the host slept) the window starts anew.
- Known noise: an outage of the host's own network too short to fail a poll counts as a death. It hits all transports
  alike.

Values are **raw samples, not percentiles**: percentiles from different clients cannot be combined, samples can. The
server feeds every sample into a Prometheus histogram, and Grafana computes the real p50/p95 across all clients.

**Tier 1 does not compare transports fairly.** `auto` starts with `plain` and leaves it only when every jumper failed, so
`plain` collects the good networks and `awg` the hostile ones, and a throttled but not blocked network never leaves
`plain`. Compare within one ASN at least; the clean comparison is Tier 2.

### Tier 2: transport probes (our own hosts inside users' networks)
A Linux host we own behind an ISP of our users, not an exit: an exit only sees the exit-to-jumper leg. It runs InnoAccess
for Linux with sharing on, and its peer is in `statistics.own_hosts`. Once an hour (first 1-2 min after the start) it runs
a short test session to every jumper over every offered transport (`plain`, `awg`, `tls`), one after the other in random
order. Same path, same moment, only the wrapping differs. Each session (`pkg/wgpclient/probes.go`, `tunprobe`) measures:
- `ConnectMs`: the WireGuard handshake and a TCP connect through the tunnel; none within 15 s = `Failed`;
- `RttMs`: five more TCP connects;
- `DownloadBps`: a download of up to 25 MB or 10 s.

How it works:
- **WireGuard and TCP run inside the process** (netstack), so the host's tunnel and routes stay as they are. gVisor is only
  in InnoAccess for Linux: the core gets the prober through `Hooks.Probe`.
- **A probe peer per host:** all jumpers share one key, and a second session with the host's own peer would take over its
  live one. A host that can probe says so in its report (`Stats.CanProbe`), the coordinator creates the peer on the host's
  interface, remembers it in `ClientState.ProbePeer` and sends its keys in the poll answer; the client keeps them in memory
  only. Probe peers are not located on a jumper nor counted as connected. An hourly job deletes those of hosts off the list.
- **The download** is `GET /download?bytes=<n>` on TCP 51999 of the server interfaces' addresses
  (`internal/app/routing/download.go`): zeros, at most 100 MB, 8 at a time, 30 s. It listens only inside the VPN. If a
  node refuses the connection, it is older than this: the session is skipped, it says nothing about the network.
- **Hourly, not every 10 min:** 3 nodes with 3 transports move up to 225 MB per run, 5.4 GB a day.
- The download is one TCP stream of the in-process stack, so on fast long paths its window is the limit, alike for all
  transports. On links of several Gbit/s 25 MB are too short to be exact. Both are far above any throttle.
- Results are dropped if their poll fails, like Tier 1. Only listed hosts may report them.
- Metrics, labels `jumper, transport, asn`: `wgportal_probe_connect_seconds`, `_rtt_seconds`, `_download_bps`,
  `_runs_total{result}` (`ok`, `connect_failed`, `download_failed`).

### Tier 3: speed test on demand
"Test speed" in InnoAccess for Windows and Android, `speed-test` in both command lines (`wgpclient.SpeedTest`): one download from the
current node through the tunnel, up to 10 s or 100 MB, from the listener of Tier 2. The user sees the result. If sharing
is on, it is also reported, once, in a signed poll of its own: `Stats.SpeedTest` (`Jumper`, `Transport`, `Bps`). Such a
report has its own rate limit on the server, as it comes between two regular ones, and nothing else in it counts. Metric:
`wgportal_client_speedtest_bps`, labels `jumper, transport, os, asn`. Users test when something feels slow, so read it as
"how slow is slow", not as the average speed.

## Reading interference out of it
Compare a treatment (a VPN transport) with a control (plain TLS to the same jumper) on the same path at the same time:

| Pattern | Likely cause |
|---|---|
| control works, `plain` connects fail | WireGuard blocked by fingerprint (fixed types 1–4, 148/92-byte handshake) |
| `plain` throughput far below `awg` on the same network | WireGuard throttled by fingerprint |
| lengths of died sessions pile up in one bucket of seconds or bytes | flow-kill or volume-cap policy |
| `PeakRxBps` of one ASN capped in one bucket | token-bucket throttle |
| control RTT clean, tunnel loss high | shaping aimed at the tunnel, not the route |
| `tls` connects fail while the control works | RST injection or SNI filtering |
| control fails too | the jumper's address is blocked outright: a routing problem, not DPI |

No single "interference index": it would hide which part moved. The dashboard shows the components.

## Server side
- `handlePollPost` passes `req.Stats` to `ha.Manager.ClientStats` (`internal/app/ha/client_stats.go`), which checks it and
  hands it, without the peer, to `MetricsServer` (`internal/adapters/metrics_client.go`), so `/metrics` serves it.
  `ClientPoll` itself is unchanged. If `statistics.listening_address` is empty, the stats are ignored and no metrics
  server starts.
- **This is a trust boundary.** Any admitted peer can send anything:
  - at most one report per peer per 10 s, the rest dropped (redials and "poll now" bring honest polls closer than 30 s);
  - at most 10 links and 20 samples per list, values clamped (RTT 0-10 000 ms, session 0-7 days, rates 0-10 Gbit/s);
  - `Jumper` must be a known node id and `Transport` a known kind, else the report is dropped;
  - `Os` is `windows`, `linux`, `android`, `ios` or `darwin` (Mac); anything else becomes `other`.
- Metrics, labels `jumper, transport, os, asn` (no peer, user or IP):
  - histograms `wgportal_client_rtt_seconds`, `_control_rtt_seconds`, `_session_seconds`, `_session_bytes`,
    `_peak_rx_bps`, `_peak_tx_bps`, with fixed exponential buckets: changing them breaks the graphs;
  - counters `_pings_sent_total`, `_pings_lost_total`, `_connects_total`, `_connects_failed_total`,
    `_control_failed_total`, `_sessions_ended_total{reason}`, `_auto_moves_total{from,to}` (no jumper or transport);
  - gauge `wgportal_client_reporters` per `asn` label (distinct users in the last 24 h), to judge how much a series
    means. It uses the label after the threshold, so small networks count under `other` here too.

### ASN
- The coordinator sees the client's own network because the poll never goes through the VPN.
  `request.ClientIp(r, trusted proxies)` gives the IP, a lookup gives the ASN, and the IP is dropped right there.
  The statistics never log or store it. (`web.request_logging` and a reverse proxy can log every request's IP.)
- Database: iptoasn.com `ip2asn-combined.tsv` (public domain, 55 MB, 719k ranges), looked up with a binary search
  (`internal/app/ha/client_asn.go`). The admin points `statistics.asn_database` to it and refreshes it with a cron job; the
  coordinator looks for a new file every hour. Without the file, `asn` is `unknown`.
- **k-anonymity:** the label is `AS<n> <short name>` only after at least 5 distinct **users** reported from that ASN in the
  last 24 h, until then it is `other`. Users, not peers: five devices of one person are no crowd. All peers without a user
  count as one user together, as they may be one person: link peers to users to get names. With few users, ASN + OS +
  jumper could otherwise point to one person. Counting keeps user -> ASN in memory for 24 h, never on disk.
- **Our own hosts skip the threshold:** `statistics.own_hosts` lists their peers; their figures are named at once and they
  do not count towards the 5. With few managed clients nothing else would have a name.

## Client side
- Config line `# wgp-stats = on`, off by default. InnoAccess for Windows: "Quality statistics" in the tunnel's view, and
  `innoaccess-cli stats-set on|off`; InnoAccess for Linux: `innoaccess stats-set on|off`. A running tunnel follows without
  a restart. InnoAccess for Android: "Share quality statistics" on the tunnel's screen, which restarts the tunnel. A newly downloaded config has it off again.
- Turning it on shows this disclaimer (`wgpclient.StatsDisclaimer`), word for word:

  > When this is on, every 30 seconds the app sends connection quality figures to your VPN server: ping times,
  > packet loss, how long connections last, how fast they were and how much data each carried in total, which VPN
  > node and connection method was used, and your operating system. It never sends what you browse, which sites or
  > apps you use, or how much traffic each of them used.
  >
  > Your server looks up which internet provider (network number, "ASN") the report came from, to tell which
  > networks interfere with the VPN, and keeps only that provider's name in these statistics, never your IP address.
  > A provider appears by name only once at least 5 users have reported from it; until then it counts as "other". If
  > you are the only user on a small network, your reports can still be told apart from others'. Turn this off if
  > that matters to you.
  >
  > To count users per provider, the server remembers for 24 hours, in memory only, which provider you reported
  > from. It does not store your figures with your name.

## Phases
1. **Done 2026-12-23:** Tier 1 in `pkg/wgpclient`, `clientapi.Stats`, the server's checks and metrics, the setting in both
   clients, the Grafana dashboard `docs/assets/client-quality-dashboard.json`.
2. **Done 2026-12-23:** ASN lookup, the k-anonymity threshold and the list of our own hosts.
3. **Done 2026-12-23:** Tier 2 probes on our own hosts, with the probe peer and the download. The nodes need the update too.
4. **Done 2026-12-23:** Tier 3 speed test, in both clients. Android has the setting and the speed test since 2026-12-30.
