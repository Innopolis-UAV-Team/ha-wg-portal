# Exits: lossy paths and transports

Status: implemented 2026-12-20 (lab: COORDINATOR REDIAL, EXIT LADDER); designed 2026-12-18, after review rounds 1 and 2. Builds on `transports.md` (the client transports) and `jumpers.md`
("Exit mode", "Exit interfaces").

## Why
- **Seen on hermes (2026-12-18):** `wgp-exit-bravo` leaves from 51.15.126.214, and 1301 of its 2880 daily polls to
  the coordinator (hq, Russia) failed with `dial tcp 77.246.159.227:443: i/o timeout`. `wgp-exit-alfa` on the same
  host leaves from 51.15.43.68 and failed none. Measured:
  - from hq, one-relay's ssh port answers 10/10 on 51.15.43.68 and 8/10 on 51.15.126.214; from relay (outside Russia)
    both answer 10/10. Port 22 on hq loses as much as 443. So the path from Russia to that one address drops traffic,
    whatever the protocol: IP-level, not DPI on WireGuard;
  - the coordinator sees the SYNs: half-open connections from 51.15.126.214 sat in hq's `SYN-RECV` in 100 of 100
    samples, while hq's listen queue counters stood still. Its answers are what gets lost;
  - **per connection, not per packet:** with a 15 s connect timeout, 8 of 12 connections still failed and every
    success took under 90 ms. A connection either works at once or never; TCP's retransmissions do not help, a new
    connection (new source port) has a fresh chance. Something on the path hashes flows onto a lossy route.
- **What it costs:**
  - **Exit links die silently.** An exit's WireGuard link to a jumper is one long-lived flow: if it hashes onto the
    lossy route, it stays dead until its source port changes. Seen: `wgp-exit-bravo`'s `wgpj2` had its latest
    handshake 10444 s (almost 3 hours) ago, while its `wgpj1` and every link of the other two exits were under
    2 minutes old. The jumper routes by the `wgx` handshake, so exit-bravo was unusable there for hours.
  - **Polls:** an exit is `Healthy` while its last poll is at most 90 s old (`ExitPollFresh`). Clients only use that
    to pick an exit and a failover target (`client.go`), and the UI shows it; a client leaves its exit only when its
    own pings fail. So lost polls make the exit flap in the UI and as a choice, and a lost `SetExit` (a client's
    failover request) is simply dropped today.
- **Transports for exits** are wanted "just in case": an exit is unattended, so it must fall back by itself.
  Transports do not fix the path above (the loss is not about the protocol), but a TLS connection is a new flow each
  time it redials, and it gets past networks that block UDP or WireGuard.

## 1. Coordinator calls: redial on a timeout
- The coordinator client's dialer (`coordinator.go`) dials with a 3 s timeout (was 5 s; working connections take under
  100 ms even across the lossy path) and, **on a timeout only**, dials again until 15 s after its first try. Its own
  deadline: `http.Transport` detaches the dial from the request's cancellation, so the call's context never reaches it.
  A refused connection or a DNS error fails at once, as today.
- Each dial is a new socket, so a new source port and a new flow. A failed dial is never pooled; a connection that
  timed out during a request is closed, not pooled, so nothing reuses a broken flow.
- Covers polls and `SetExit` alike, on Linux and Windows (one core). No timers or counters in the run loop, and no
  extra `applyExit` runs.
- Load: none extra against a coordinator that refuses or answers; against one that drops SYNs, at most 5 dials per
  call instead of 1.
- Polls reuse a kept-alive connection while the server keeps it (the Go client keeps idle ones for 90 s, polls come
  every 30 s), so a working flow is not given up. On hermes this depends on hq's nginx `keepalive_timeout`: check it,
  a value above 30 s spares most new connections.

## 2. Exit links: new ports, then TLS
The exit keeps a small **ladder state per jumper link**, a package variable in `exit_linux.go` keyed by
`(MeshIndex, jumper IP, ExitPort)`: the step, when it was taken, and the TLS processor if any. `applyExit` (every poll,
failed ones too, so every 30 s; on `Run`'s goroutine, so no locking) checks each link and passes **the state's
endpoint** to `ensureJumperLink`, so re-applying keeps the ladder's choice and repairs any stray roam.

- A link is **stale** when `now − max(latest handshake, step taken) > 180 s` (`ExitHandshakeFresh`, the age at which
  the jumper stops using it; a link without a handshake counts from its step). The keepalive (25 s) makes a working
  link handshake every 120–145 s, so it is never stale, and each step gets 180 s to work.
- **Each stale period, one step:**
  1. plain, as today, with a random listen port;
  2. stale → a new listen port, still plain: a new source port is a new flow on the path. The kernel picks it
     (`ListenPort` 0, passed only on a step), so no port is chosen or stored, and none can be busy;
  3. stale again → TLS, if the interface offers `tls` and the jumper has a `TlsHost`: the endpoint becomes a local
     processor (`dialTransport`, the client's code) to `<TlsHost>:443`, path `<tls Path>/x<slot>`, **and** a new
     listen port, so a late plain packet from the jumper cannot roam the peer back. Order: start the new processor,
     set the endpoint, close the old one. Without `tls` the link keeps
     stepping through new ports.
  - A handshake after a new port (still plain) resets the link to step 1: the next loss tries another port before
    TLS, which costs throughput.
  - On TLS, a closed connection redials after 2 s (the processor's own behaviour), each time a new flow. A
    connection that silently stops passing traffic is not noticed by the processor (no read deadline); the stale check
    catches it: a stale TLS link gets a new processor and port, as in step 2.
- **Back to step 1:** while the poll answer marks the jumper unhealthy (`Healthy`, the coordinator's probe), its link
  is reset and its processor closed. A jumper that is down for maintenance would otherwise push every exit to TLS for
  good.
- The state is dropped and the processor closed when the key leaves the poll answer (the jumper is gone, or its IP or
  the exit's port changed) and in `removeExit` (exit mode ends, or `Run` stops). A new key starts at step 1.
- shortcut: a link stays on TLS until the process restarts or its key changes; add a plain retry every hour if TLS
  throughput turns out to matter.
- Nothing else changes on the exit: `wgpj<n>` keeps its interface, addresses, mark rules and NAT. The processor's own
  connection gets no mark, its source is no VPN subnet (so `WGPC-NAT` ignores it), and it leaves through the main
  table like the polls; in the Docker exit, the bridge's NAT to `EXIT_IP` gives each new connection a new flow too.
- The poll answer already carries `Transports` and `Jumpers[].TlsHost` for exits: no API change. No strategy setting
  for exits.
- One unit test drives the ladder with a fake clock and handshake ages: stale → new port → TLS; a changed key closes
  the processor and starts over.

## 3. Node: TLS paths for exits
- The node's TLS listener (443, `internal/app/transport/tls.go`) routes by exact path. When no route matches, it also
  accepts `<route path>/x<n>` for n in 1–63 and forwards to `127.0.0.1:<51900 + n>`, i.e. into `wgx<n>`. No exit
  candidates in the transport manager, no extra routes or listeners.
- Safe: only the exit's key can complete a handshake on `wgx<n>`, and its UDP port 51900+n is public anyway. Anyone
  who knows the path is a client of the interface.
- Everything else is the client path: the certificate, the rate limits, the loopback source per connection, the
  session registry. `wgx<n>`'s peer roams to the loopback address, and the session code already resolves `wgx`
  endpoints. (The peer statistics hold one session per peer, so for an exit they may show its plain link to another
  jumper; seen in the lab.)
- "Usable here" stays the `wgx` handshake age: it does not care how packets arrive.

## Not in this version
- **`awg` for exits.** A translator forwards everything on its port to one interface, and `wgx` shares `wg0`'s key,
  so a handshake for `wgx<n>` cannot be told from a client's. It needs per-slot keys or new published ports
  (recreating `net`). Add it if TLS throughput is too low or TLS gets blocked.
- **Throughput.** On TLS, all internet traffic of the clients on that jumper crosses user space on both ends, TCP over
  TCP (lab, 2026-12-17: `awg` reached 530 Mbit/s against 3.1 Gbit/s plain; TLS is likely lower). It is a fallback.
- **Timing.** A link reaches TLS about 6 minutes after it broke; the jumper stops using it after 3, and its clients'
  traffic leaves through another exit meanwhile. Fine for a fallback.
- **Moving `wgp-exit-bravo` off 51.15.126.214.** Only a different address avoids the lossy path for good; that is an
  operational choice (a new IP at the hoster), not code.

## Lab (test/ha-vagrant)
- Coordinator calls: on the orchestrator, drop half of the SYNs from client-linux3 to 8888
  (`-m statistic --mode random --probability 0.5`) and kill its connections every 20 s (`ss -K`), so every poll
  dials anew; over 5 minutes at most one `poll failed` (5 tries per call: about 3 % of calls fail by chance).
- Exit ladder, after the TLS section of `run.ps1` (it sets the `tls` transport and the nodes' TLS hosts), with the
  lab CA installed on exit-a (the processor checks the certificate against the system roots), on exit-a with node-a:
  - drop UDP from exit-a's current listen port to node-a's exit port → within about 3.5 minutes a new port, and the
    `wgx` handshake on node-a is fresh again. (A managed client on node-a with exit-a moves to another exit meanwhile,
    as it should: its pings through exit-a fail for minutes.)
  - drop all UDP from exit-a to node-a → after another new port, the link moves to TLS; a client on node-a that
    chooses exit-a again leaves from exit-a's address; it is still on TLS two polls later; the HA page shows exit-a's session as
    `tls`;
  - node-b's link stays plain throughout;
  - block the coordinator's probe through node-a (its UDP to node-a's `wg0`) until the poll answer marks node-a
    unhealthy → the link is back on plain, no processor runs; unblock → plain works again. (Stopping node-a's app
    container does not do it: the probe goes through WireGuard, which keeps running.)

## Deployment (hermes)
- Check first: the interface offers `tls` and both nodes have a TLS host (alfa-cats and bravo-cats.innospector.ru,
  set 2026-12-17, and clients use them).
- Nodes first (the paths are inert without exits using them), then the exits one at a time; they run the old image
  `ha-c4e3940`, so they also get the redialing coordinator client. Each step needs the user's go-ahead.
