# Jumpers, exits and the client manager

Status: implemented in phases 1 to 6 (each notes where the code differs); designed 2026-12-12, revised after review
rounds 1 and 2. It replaces the DNS failover of `docs/design/ha.md`.
Galera, node registration, the kernel reconciler, the probe and the routing lists from that design stay. Keep this
file updated when the implementation diverges.

## Why
- **DNS failover is too slow.** The DNS provider allows TTLs of 3600 s or more, so moving `vpn.<domain>` takes up
  to an hour.
- **Blocking is regional and gets worse.** A server can be reachable from one place and not from another, so
  "one active node for everyone" no longer fits.

Instead, every jumper serves users at the same time, and the client picks one. Failover moves from DNS to the
client, which switches its WireGuard endpoint at once.

## Terms
- **Coordinator:** the `orchestrator` role, renamed in the docs only; the config value `ha.role: orchestrator` stays.
  It runs the UI, the control plane and the client API. It never carries VPN traffic, so it is a clean host.
- **Jumper:** the `node` role. Users connect to it. All jumpers are active; there is no "active node" any more.
- **Exit:** an Ubuntu host running the managed client (since 2026-12-20 InnoAccess for Linux, earlier `wgp-client`) whose peer an admin admitted as an exit. It has a tunnel to every
  jumper and masquerades client traffic out of its default interface.
- **Managed client:** a client running the core `pkg/wgpclient`: InnoAccess (Windows, Linux); `wgp-client` until 2026-12-20. **Plain client:** any WireGuard client with a downloaded config.

## Architecture
```
                         coordinator (clean host): UI, client API, Galera member
                       ▲ poll (direct, never through the VPN)
   managed client ─────┤
   plain client        │
        │ udp to a.vpn / b.vpn (static DNS records, one per jumper)
        ▼
   JUMPER A ══ wgm (mesh, point to point) ══ JUMPER B        all jumpers: wg0 with every peer, Galera member
     │ wgx1  │ wgx2                            │ wgx1  │ wgx2
     ▼       ▼                                 ▼       ▼
   EXIT 1  EXIT 2  ◄──── every exit has one tunnel to every jumper ────
```
**Rule of the design: one WireGuard interface per link, and routes do all the choosing.** Inside one interface,
WireGuard picks the peer by the destination address alone (cryptokey routing), and ignores a route's next hop. So
"send client X to exit 2" can only be a route to a different interface, never a route inside `wg0`.

## Ports and deployment
- Node containers live in the `net` container's network namespace, and only published ports are reachable. Adding
  ports later means recreating `net`, which tears the tunnels down. So the node compose publishes fixed UDP ranges
  from the start:
  - `51701-51763`: mesh. Port 51700 + `MeshIndex` (1–63), a constant.
  - `51901-51963`: exits. Port 51900 + `Slot` (1–63), a constant.
- Allocating a slot or mesh index outside its range is refused, and so is any `wgx`/`wgm` port that equals an
  interface listen port.
- The client API shares the UI listener. The HA guide tells admins to expose only `/api/v1/client/*` publicly
  through their reverse proxy.
- **Source IPs behind the proxy:** `/client/ip` and the exit's egress IP use `request.ClientIp(r,
  web.trusted_proxies...)`. The HA guide sets the proxy's address there. Without it, a node would join with the
  proxy's IP as its `PublicIp` and break Galera.
- `wgx`, `wgm` and `wgpj` take the MTU of the server interface, not the kernel default.
- `ImportNewInterfaces` skips `wgx*`/`wgm*`. Otherwise a standalone server with `import_existing` imports them into
  the DB on restart.
- **Standalone** is a cluster of one jumper. The poll returns one jumper with `MeshIndex` 1 and `Ip` = `ha.public_ip`,
  which becomes required once an exit exists.

## Jumpers
### All active
- Every jumper keeps `wg0` with every peer, from the replicated DB (unchanged).
- Each jumper has its own static DNS record, made by the admin at the DNS provider. `HaNode.Endpoint` (`host:port`,
  default `PublicIp:<wg0 port>`) is what plain clients' configs can use. The poll always sends `PublicIp`, because
  resolving a name through tunnel DNS fails when the tunnel is down.
- `HaNode.Draining`: the jumper keeps serving, but managed clients move away and pick it last. This is how a jumper
  is decommissioned.
- **Removed:**
  - the reg.ru updater, promotion and automatic failover;
  - `on_promote` and the "active node" (`SetActiveCheck` gating);
  - the exit check and its probe peer.
- The node probe stays as information: it tells the admin and managed clients which jumpers the coordinator reaches.
- Plain clients keep the endpoint in their config. `vpn.<domain>` can stay as a static record pointing at one jumper,
  so existing configs keep working.
- HA interfaces get a default `PersistentKeepalive` of 25 s for new peers. Idle plain clients without keepalive are
  located nowhere, so other clients cannot reach them until they send traffic.

### Client location
- **The location loop runs on every jumper every 5 s**, independent of `data_collection_interval`. It is the only
  `HaPeerSession` writer; the statistics collector stops calling `ReplaceHaPeerSessions`.
  - It reads `wg0` and `wgx` handshakes with wgctrl. It upserts this jumper's rows (peer, handshake, endpoint,
    counters) and refreshes `UpdatedAt` every tick for rows with a handshake younger than `rekey_timeout`; it deletes
    the rest. The DB load stays proportional to active clients.
  - It reads all sessions and computes `domain.PeerLocations(sessions, probePeers, exitPeers)`: **a client is on the
    jumper with the freshest handshake**.
  - HA probe peers are never located, they are always local: the coordinator probes all jumpers in parallel with one
    probe peer. Exit peers are never located either; their rows only feed exit health.
  - It hands the remote `/32`s to the routing manager and calls `routing.Kick()` when the fingerprint of locations,
    `ClientState` or exit usability changes. The overlay and rules 5215 follow within seconds, not on the 30 s routing
    interval.
- **A jumper never routes a peer away if its own kernel handshake is newer than the freshest one in the DB**, so a
  client that just moved here works at once, before the DB catches up.
- Every jumper computes locations itself. No coordinator is needed, and roaming works while the coordinator is down.
- **Statistics:**
  - The jumper a peer is located on writes its `PeerStatus` and metrics, and runs its ping checks; a ping from any
    other jumper would be answered to the shared `10.69.0.1` on the client's jumper.
  - Peers located nowhere, and `InterfaceStatus`, are written by the jumper with the lowest node id among those with
    a fresh heartbeat.
  - Traffic deltas use the writer's in-memory counters from its previous tick; without a previous tick of its own
    the delta is 0. Nothing is stored for them, and a client moving between jumpers creates no bogus traffic.

### Overlay table and rule order
One extra table per jumper, `wgp-overlay`. Its number is `ExitRoutingTableBase + 0`, which no exit table uses
(ifindex is never 0), so the route manager's all-tables cleanup in `setRoutesForFamily` skips it. A second table,
`ExitRoutingTableBase + 1` (ifindex 1 is `lo`, never a `wgx`), holds only `unreachable default` for clients that must
fail closed.

The overlay is part of `PolicySpec`, so the policy controller is its single owner: `Apply` sets it exactly as
specified, and `removeExitRoutes` never deletes it as a stale exit table. The location loop (phase 3) only supplies
the remote `/32`s.

| pref | rule | purpose |
|------|------|---------|
| 5100 | `lookup <overlay>` | every server interface subnet `dev <that interface>`; the non-default allowed IPs of its non-exit peers (`GetAllowedIPs`, e.g. site-to-site networks) `dev <that interface>`; the `/32` of clients located on other jumpers `dev wgm<n>`; exit tunnel IPs `dev wgx<slot>`. Routes carry `src` = the interface's first address of the same family, except IPv4 routes `dev wgm<n>`: `src` = `169.254.87.<own mesh index>` (`domain.MeshSourceIp`, on every `wgm`), because the shared interface address would route the reply to the other jumper's own stack. That jumper masquerades `169.254.87.0/24` to its interface address (`WGP-NAT`) and routes `169.254.87.<n>/32 dev wgm<n>` here |
| 5200 | `iif wg0 fwmark bypass lookup main` | bypass lists (unchanged) |
| 5210 | `iif wg0 from <probe peer> lookup main` | the node probe never uses an exit (unchanged) |
| 5215 | `iif wg0 from <client> lookup <exit table of slot>` or `lookup main` | per-client exit, or `none` |
| 5220 | `iif wg0 lookup <exit table of the effective default exit>` | clients without their own `Exit`: the default exit, or its fallback (steps 2–4 below), so a dead default exit costs one rule change, not one per client |

- All VPN-internal traffic is decided at 5100 and never reaches an exit table. That covers two clients on the same
  jumper, clients on different jumpers and exit tunnel IPs. The more specific `/32`s beat the subnet route.
- Exit tables keep the existing formula `ExitRoutingTableBase + ifindex`, with the ifindex of the `wgx` interface:
  `default dev wgx<slot>`, plus `::/0` with IPv6.
- 5215 rules exist only for clients with their own `Exit` (an exit id or `none`) whose effective exit differs from
  the 5220 target.
- shortcut: one 5215 rule per such client. Switch to ipset + fwmark per exit above about
  1000 such clients.
- `WGP-FWD` ends, after the blackhole REJECT rules, with ACCEPT rules per server interface X: `-i X -o wgx+`,
  `-i wgx+ -o X`, `-i X -o wgm+`, `-i wgm+ -o X`, and once `-i wgx+ -o wgm+`. Never `X→X` or `X→Y`, so the admin's own isolation rules still
  apply. Docker's `FORWARD DROP` would drop these paths otherwise.
- **Client isolation** has to be written as `-s <subnet> -d <subnet> -j DROP`: `-i X -o X` does not cover clients
  on other jumpers, whose traffic arrives through `wgm`. The HA guide says so.
- **Exits cannot spoof clients:** `WGP-FWD -i wgx<slot> -s <VPN subnets> ! -s <exit tunnel IP> -j DROP` comes
  first. A `wgx` peer accepts any source (`0.0.0.0/0`).
- **`WGP-NAT`** (nat table, jumped first from `POSTROUTING`): `-o wgx+ -j ACCEPT`, `-o wgm+ -j ACCEPT`. Traffic into
  exits and the mesh is never NATed, whatever the PostUp hook does. Today's documented `MASQUERADE` without `-o`
  would otherwise rewrite it to the jumper's eth0 address, and the exit would drop it.
- TCP MSS is clamped to the path MTU on all `wg+` interfaces.
- `rp_filter` is set in the node compose `sysctls` (`net.ipv4.conf.all.rp_filter=2`, `default.rp_filter=2`), not
  per interface. `/proc/sys` is read-only in the container, and replies from exits carry internet sources.
- **The overlay, mesh and FORWARD/NAT parts are applied whenever the cluster has more than one jumper or an exit**,
  independent of the "exits or lists exist" gate that today removes everything.

### Exit interfaces
- An exit is an exit candidate peer, as today. `ExitCandidate` gets:
  - `Slot int`, unique across all interfaces, allocated when the peer is added and kept by `ReplaceExitCandidates`;
  - `IsDefault bool`, which replaces the `0.0.0.0/0` marker in the peer's extra allowed IPs.
- **Admission:** `SetExitCandidates` rejects peers without a stored private key (the coordinator did not generate
  the key) and peers with a `UserIdentifier` (a user could download the exit's key).
  - `ValidatePeer` rejects later edits that give a candidate a `UserIdentifier` or change its key.
  - Exit peer configs can be downloaded by admins only.
  - `EgressIp` is no longer entered: the poll provides it.
  - Migration: existing candidates that fail admission stay, but are flagged in the UI until the admin fixes them.
- For each candidate, every jumper creates `wgx<slot>`:
  - the interface's private key (all jumpers share it);
  - listen port `exit_port_base + slot`;
  - one peer: the exit's public key and PSK, allowed IPs `0.0.0.0/0` (and `::/0`), no endpoint (the exit initiates
    and keeps the tunnel alive);
  - address `169.254.87.<own mesh index>/32`, as on every `wgm`. The loose `rp_filter` drops what comes in by an
    interface without an address and leaves by `wgm<n>`, see "Mesh" (lab, 2026-12-29).
- The exit peer also stays in `wg0`, so no peer save path changes. It never handshakes there, and rule 5100 routes its
  tunnel IP to `wgx<slot>`.
- **Exit health is per (exit, jumper).**
  - A jumper decides "usable here" from its own kernel: the `wgx` handshake is younger than 180 s.
  - The `HaPeerSession(NodeId, exit peer)` rows only feed the UI and the poll's `Healthy`.
  - Globally, an exit is alive while its exit-mode poll is fresh (3 poll intervals).
- **Effective exit**, computed by each jumper when it builds rules and never stored:
  1. the client's assigned exit, if usable on this jumper;
  2. else the interface default exit, if usable;
  3. else the usable exit with the fewest assigned clients;
  4. else **unreachable**: the client's 5215 rule points to an exit table that holds `unreachable default`. It fails
     closed, so traffic never silently leaves from the jumper's IP. Only a client whose own `Exit` is `none` uses
     `lookup main`, and so does every client without its own exit while the interface has **no default exit**: no
     exit chosen means the jumper's own uplink, as before exits existed (lab-verified 2026-12-12).

  This covers plain clients on a dead exit with nothing to revert later. It also works for managed clients, which
  additionally pick a new exit themselves.
- **Migration:** a candidate that carries the `0.0.0.0/0` marker becomes `IsDefault`. The marker stays until every
  jumper reports the new version in its heartbeat (`HaNode.Version`), because old jumpers still route by it. New code
  ignores the marker, and the coordinator strips it once all jumpers are new.

### Mesh
- `HaNode` gets `MeshIndex int` (1–63) and `MeshPublicKey`.
  - On every start, a jumper creates `data/ha/mesh.key` if it is missing. It writes `MeshPublicKey` to its own
    `HaNode` row with the heartbeat.
  - A missing `MeshIndex` is allocated as the lowest free one, under a unique index, retrying on conflict. This covers
    nodes that joined before this feature (`-ha-init` returns early once `joined` exists) and parallel joins.
  - `MeshIndex` is needed from phase 2 on, because exits name their interfaces by it.
- Jumper i has `wgm<j>` for every other jumper j:
  - listen port 51700 + j;
  - one peer: j's mesh key, endpoint `j.PublicIp:51700 + i`, allowed IPs `0.0.0.0/0` and `::/0`, keepalive 25 s;
  - address `169.254.87.<own index>/32`, the source of the jumper's own traffic (rule 5100). Routes use `dev`, and the
    overlay table decides.
- **Disguise (2026-12-23):** providers drop WireGuard between two jumpers too, so a link between two jumpers that
  support it is AmneziaWG on the wire. `internal/awg` translates at both ends (`awg.DialMesh`), as for clients.
  - The profile comes from the X25519 secret of the two mesh keys (`awg.MeshProfile`): nothing to configure or store,
    and each link looks different.
  - The translator takes over port 51700 + j, so the published ports stay; `wgm<j>` moves to 51600 + j, reached only
    by its translator on 127.0.0.1.
  - `HaNode.DisguisesMesh()` says whether j supports it (it came with realms and uses the same mark). Otherwise the
    link stays plain, so nodes can be updated and rolled back one at a time.
  - shortcut: a userspace translator, about 300 instead of 1500 Mbit/s in the lab. Batch its system calls
    (`recvmmsg`/`sendmmsg`) if client↔client traffic between jumpers needs more.
- Full mesh, no multi-hop: if the A↔B link itself is blocked, client↔client traffic between clients on A and B fails.
  shortcut: add a routing daemon (Babel) when partial mesh links become real.
- The mesh carries client↔client traffic. Internet traffic does not cross it, because every exit connects to every
  jumper and sends replies to the jumper the client's latest packet came through. The exception: after a client moved,
  the replies on a connection on which it sends nothing (a download) come to its old jumper, which passes them on
  (`wgx` to `wgm`) until the client sends on that connection again.

## Exit mode (`wgp-client`, Ubuntu only)
- The coordinator sets the mode: the poll answer says `Mode: exit` when the peer is an admitted exit. The cached
  answer keeps the mode while the coordinator is down.
- For each jumper (by `MeshIndex` n), an interface `wgpj<n>`:
  - the exit's private key;
  - its tunnel address as `/32`, so no duplicate prefix routes appear in the main table;
  - peer = the jumper key, endpoint `jumper PublicIp:51900 + slot`;
  - allowed IPs = the VPN subnets; keepalive 25 s.
- **Reply path by connection mark** (mask `0xff`, tables `0x5750 + n`):
  - mangle `PREROUTING`: `-j CONNMARK --restore-mark --mask 0xff` first, then
    `-i wgpj<n> -j CONNMARK --set-mark <n>/0xff` on **every** packet;
  - `--restore-mark --mask 0xff` in mangle `OUTPUT` too, for the exit's own replies such as ping;
  - rule `fwmark <n>/0xff lookup <0x5750 + n>`, where that table holds only `<VPN subnets> dev wgpj<n>`;
  - client packets themselves never carry a restored mark that matters: they leave through the main table to the
    internet. Replies go to the jumper the client's **latest** packet came through, so a flow follows its client to
    a new jumper, and UDP flows that keep their 5-tuple don't stay stuck on a dead jumper. The exit needs no
    knowledge of client locations.
- `-s <each VPN subnet> ! -o wgpj+ -j MASQUERADE` (a multi-homed exit NATs every uplink), `ip_forward=1`, `rp_filter=2`, MSS clamping, and
  `FORWARD -i wgpj+ -j ACCEPT` / `-o wgpj+ -j ACCEPT` (ufw defaults FORWARD to DROP).
- **Liveness:** the exit's poll goes directly out of its uplink. The coordinator records the poll's source IP as the
  exit's egress IP and the poll time as liveness. There's no separate self-check and no third-party URL.

## Coordinator client API
### Managed config
The peer's normal wg-quick config with extra comment lines. wg-quick ignores comments, so the same file works as a
plain config:
```
# wgp-coordinator = https://portal.example.com      (web.external_url)
# wgp-coordinator-ip = 203.0.113.10                  (ha.coordinator_ips, repeatable; default ha.public_ip)
# wgp-coordinator-key = <base64 X25519 public key>
```
- The client dials the pinned IPs with the URL's host name as TLS server name, so DNS poisoning cannot redirect it.
- The poll also returns the coordinator IPs, so a replacement coordinator's address reaches clients.
- `JumperIp` (first address of the server interface) comes from the poll only. Until the first poll, the client uses
  the first host of the config's first allowed IP, so a client never needs it to start.

### Authentication: the config's WireGuard key
- The coordinator has a static X25519 keypair in `HaState` (private key `encstr`-encrypted), generated on first
  start.
- `K = HKDF-SHA256(X25519(client private, coordinator public), info "wgp-client-auth v1")`. The coordinator computes
  the same from its private key and the peer's stored public key.
- Request header: `Authorization: WGP-HMAC peer=<client public key>, ts=<unix seconds>, sig=<base64 HMAC-SHA256(K,
  method "\n" path "\n" ts "\n" hex(sha256(body)))>`.
- **Responses are signed too, bound to their request:** `X-WGP-Sig: ts=<unix>, sig=<base64 HMAC-SHA256(K, "resp\n"
  <request sig> "\n" ts "\n" hex(sha256(body)))>`. The client rejects, and does not cache, unsigned answers or
  answers to another request. A TLS man-in-the-middle with a state-installed root therefore cannot feed it forged or
  replayed jumper IPs, which would otherwise leak traffic outside the tunnel.
- Rejected:
  - an unknown, disabled or expired peer;
  - a timestamp more than 60 s off;
  - a bad signature (compared in constant time);
  - an all-zero shared secret (Go's `crypto/ecdh` errors on it).
- **Clock skew:** a 401 for a stale timestamp carries a signed `ts` (signed with `K` like any response). The client
  takes its clock offset only from a signed `ts`, and retries once.
- shortcut: no nonce cache. TLS hides the requests, and replays within 60 s are idempotent (poll, set exit). Add a
  nonce cache if a non-idempotent call appears.
- Whoever has the config already has full VPN access, so tying API access to the same key adds no new secret.
  Disabling the peer revokes both.

### Endpoints (v1, client auth; not the admin basic auth)
- `GET /api/v1/client/ip` (no auth): the caller's IP as plain text. It is the default `ha.probe_url`, and `-ha-init`
  uses it for an empty public IP, replacing ipify.
- `POST /api/v1/client/poll` body `{Version}` → `{Mode, Jumpers: [{NodeId, MeshIndex, Ip, Port, Healthy, Draining}],
  Exits: [{PeerId, Name, TunnelIp, Healthy}], AssignedExit, PreferredJumper, Mtu, JumperIp, CoordinatorIps,
  ExitPort, Subnets}`. `ExitPort` and `Subnets` are for exit mode. The poll marks the client managed and records the
  version and the time.
- `PUT /api/v1/client/exit` body `{Exit}` (`""` = interface default, `"none"`, or an exit peer id) → same as poll.
  `wgp-client exit-set` calls it directly, with no IPC to the service, which picks the change up at its next poll.
- Implemented (phase 1): the signed path is the request path as the server sees it, including `web.base_path`;
  `# wgp-coordinator` is `web.external_url + web.base_path`, and the default `ha.probe_url` is that plus
  `/api/v1/client/ip`. Nodes do not serve the client API. Code: `pkg/clientapi`, `internal/app/ha/client.go`,
  `internal/app/api/v1/handlers/endpoint_client.go`.

### Data
- `ClientState` (new, key `PeerIdentifier`):
  - `Exit`: `""` = default, `"none"`, or an exit peer id;
  - `PreferredJumper`: `""` = any;
  - `Managed bool`, `LastPollAt`, `Version`.

  The admin sets `Exit` and `PreferredJumper` on the Routing page; the client sets both too (`PUT /client/exit`,
  `PUT /client/jumper`; the last write wins). After a failover the client goes back to its preferred jumper only at
  night (03:00-05:00 its local time, at most once an hour, when the coordinator sees it healthy). It is re-keyed on
  `TopicPeerIdentifierUpdated`, like exit candidates.
- `Managed` is set at the first poll and never cleared by silence: a managed client whose coordinator is blocked must
  not be treated as plain.
- **MTU:** the global value is the interface's `PeerDefMtu`, a per-peer value the existing peer MTU field. The UI
  warns when a peer's MTU differs from the default; a local client override logs a warning.

## Managed client (`cmd/wgp-client`)
Since 2026-12-20 the core is `pkg/wgpclient` and the clients are InnoAccess for Windows and for Linux (its own
repository); `cmd/wgp-client` is gone. The section keeps the original design.
One Go binary in this repo, using the existing dependencies (wgctrl, netlink, `pro-bing` for ICMP, `x/sys`).
- `wgp-client run --config <managed config>` is the service. Local overrides (`--jumper`, `--exit`, `--mtu`) win over
  the coordinator, with a warning. `wgp-client exit-set <name|none|default>` and `wgp-client status` are the other
  commands.
- **State cache** `/var/lib/wgp-client/state.json` (Windows: `%ProgramData%\wgp-client`) holds the last signed poll
  answer, so a start without the coordinator still knows every jumper and the mode.
- **First choices, as the RFP asks:** at start, the preferred jumper, else a random healthy one. A managed client
  without an assigned exit picks a random healthy exit at its first poll and sets it with `PUT /client/exit`, unless
  its config has no default route (a split config).
- **Routing:**
  - With an exit, allowed IPs = `0.0.0.0/0` (and `::/0`) minus the coordinator IPs minus every jumper IP. One
    prefix-subtraction function computes this (the "AllowedIPs calculator"). The excluded addresses always take the
    normal default route, on both systems, with no fwmark tricks.
  - Exit `none`: the config's allowed IPs without default routes (split tunnel).
  - A split config (no default route) with the interface default keeps its allowed IPs and uses no exit; choosing an
    exit adds `0.0.0.0/0` (and `::/0` if the client has an IPv6 address), as above.
- **Health loop** every 5 s: ICMP to `JumperIp` (always answered by the jumper the client is on) and to the exit's
  tunnel IP.
  - **Endpoint pinning:** all jumpers share one key, so a stale packet from the old jumper makes WireGuard roam the
    endpoint back. Every tick re-applies the chosen endpoint if the kernel's differs, and logs
    `endpoint roamed to X, reset to Y`.
  - **Jumper failover:** after 3 failures in a row, switch to the next jumper: preferred first, then the healthy ones
    shuffled, draining ones last. Log `FAILOVER jumper A -> B: <reason>`.
    Since 2026-12-20 a jumper may have **extra IPs** (`HaNode.ExtraIps`, set by the admin for a second interface; in
    the poll's `Jumper.ExtraIps` and as a fourth field of `# wgp-jumper`): the client first tries them in order
    (`FAILOVER address A -> B`), and leaves the jumper after the last. A poll does not pull it back to the public IP
    while it is on a listed extra IP. All of them are excluded from the tunnel. Exits, the mesh and the coordinator's
    probes keep using `PublicIp`; `isNodeIp` (the nodes' DNS relay) accepts the extra IPs too.
  - **Exit failover:** after 3 exit failures while the jumper is fine, `PUT /client/exit` with the next healthy exit.
    If the coordinator is unreachable, log `exit failover impossible: coordinator unreachable` and keep the current
    exit; the jumper's effective-exit fallback still applies.
  - **No usable exit** (all exits failed, or the jumper's fallback ends in unreachable): the client switches its own
    routing to split tunnel, as with exit `none`, so internet traffic leaves from the client's own connection. It
    logs `NO EXIT: split tunnel until an exit is back`. It keeps pinging the exits and returns to its exit once one
    answers. The user decided this on 2026-12-13: managed clients fall back to their own uplink, plain clients are
    blocked (rule 5215 → unreachable).
  - **Auto-heal:** when every jumper failed in a full pass, recreate the interface (Windows: reinstall the tunnel
    service), with backoff from 5 s to 5 min. Also on a network change or a wake from sleep.
- **Poll** every 30 s, directly (the coordinator IPs are outside the tunnel). It applies endpoint, MTU, exit and mode
  changes.
- **Linux:** the client creates `wgp0` itself (netlink + wgctrl), installs the allowed IP routes in the main table and
  sets DNS through `resolvectl`. Runs as a systemd unit.
- **Windows:**
  - The client writes `wgp0.conf` and installs it with `wireguard.exe /installtunnelservice`; it switches endpoints
    with `wg.exe set`.
  - Changes to allowed IPs or MTU reinstall the tunnel, which causes a short blip.
  - It runs as a scheduled task as SYSTEM, like the current re-resolve task (phase 6: a Windows service instead).
  - No exit mode on Windows.

## Phases (each verified in the Hyper-V lab before the next)
The order keeps a running cluster working at every step: the jumpers only become all-active once exits reach every
jumper and the mesh carries client↔client traffic.
1. **Coordinator client API:** coordinator key, signed requests and responses, `/ip`, poll, set exit; `ClientState`;
   managed config download; ipify replaced. Unit tests.
2. **Exits over `wgx`:**
   - `Slot`, `IsDefault`, admission checks, migration;
   - `HaNode.MeshIndex` (allocation and backfill) and `HaNode.Version`;
   - the port ranges in the node compose;
   - overlay table, rules 5100/5215/5220, `WGP-NAT`, `WGP-FWD`;
   - the effective exit from the kernel's `wgx` handshakes;
   - `wgp-client` in exit mode (Linux).

   DNS failover still runs.

   Implemented (phase 2), where it differs from the text above:
   - Anti-spoofing is two rules per exit, because iptables cannot combine `-s subnet ! -s ip` without an extra match
     module: `-i wgx<slot> -s <tunnel IP>/32 -o X -j ACCEPT` per server interface X, then
     `-i wgx<slot> -s <VPN subnet> -j DROP`.
   - MSS clamping is the mangle chain `WGP-MSS` (jumped first from `FORWARD`): `-o wg+` SYN, clamp to PMTU.
   - `Slot` has no DB unique index (old rows are all 0); the coordinator allocates it, skipping slots whose port is an
     interface listen port. `HaNode.MeshIndex` is a nullable `*int` under a unique index.
   - A jumper with candidates that have no slot yet (before the coordinator's migration) builds no `wgx` for them.
   - While any node reports no `Version`, `PUT /routing/exits/{iface}/active` moves the legacy marker as well.
   - The migration runs on the coordinator and on standalone servers every minute until done
     (`routing.Manager.RunExitMigration`). Candidates failing admission are kept and flagged (`Problem`).
   - `wgp-client` exit mode uses pref 5750 for its fwmark rules and the chains `WGPC-PRE`, `WGPC-OUT`, `WGPC-MSS`,
     `WGPC-FWD`, `WGPC-NAT`; it removes them, the rules and `wgpj*` when it stops.
3. **Mesh and location:** mesh keys, `wgm` interfaces, the location loop as the only session writer, location
   routes.

   Implemented (phase 3), where it differs from the text above:
   - The location loop is `routing.Manager.RunLocation` (nodes only). It reads the kernel through the policy
     controller (`KernelSessions`, wgctrl: the server interfaces and every `wgx`) and kicks the routing manager only
     when the locations change; `ClientState` and exit usability changes keep their existing triggers.
   - `domain.PeerLocations(sessions, local, probePeers, exitPeers)`: `local` is this node's kernel view, considered
     next to the DB rows, which is the kernel-newer guard. The caller passes only fresh rows. Equal handshakes go to
     the lowest node id. Both HA probe peers (node and exit probe) are never located.
   - The sessions write upserts this node's rows and deletes its rows for other peers in one transaction (by peer,
     not by timestamp, so `DATETIME` precision cannot delete fresh rows). Probe and exit peer rows are written too.
   - `HaPeerSession.Fresh()` is now 3 location ticks (15 s) instead of 3 statistics intervals, so the HA page and
     per-node stats follow the new writer. `connectedPeers` now also counts exits' `wgx` sessions on each node.
   - Review fix: the location loop judges freshness (the session rows and the stats leader's heartbeats) by when
     it saw a node's newest timestamp change, on its own clock (`domain.WriterClock`), not by comparing clocks. A
     DB clock (`SELECT CURRENT_TIMESTAMP`) would not help: every node reads its local Galera member, on its own
     host's clock. A change that proves another node's clock is more than 5 s off logs one WARN (`the clock of
     another HA node is off, check NTP`), because handshake times of different nodes are still compared.
     `Fresh()` stays clock-based for the HA page and per-node stats on the coordinator (display only).
   - Overlay routes of a remote peer are its `GetAllowedIPs` without default routes (its addresses as host routes
     and its extra allowed IPs). Without `wgm<j>`, its addresses get no route (the subnet route applies) and its
     networks keep `dev <iface>`.
   - The gate is `PolicySpec.HasOverlay()`: exits, or more than one node with a `MeshIndex` (`PolicySpec.Mesh`). It
     also applies the `wgx` FORWARD accepts, which are inert without `wgx`. `wgm<j>` needs j's `MeshIndex`,
     `MeshPublicKey` and `PublicIp`, and this node's own `MeshIndex` and key.
   - shortcut: a `wgm` port equal to an interface listen port is not refused at mesh index allocation; the default
     ports do not collide. Reserve such indexes in `AllocateHaNodeMeshIndex` if custom ports appear in 51701-51763.
   - Lab finding: a client moves jumper only with a new session. All jumpers share the interface key, so changing
     just the endpoint (`wg set ... endpoint`) keeps the old session, and the next packet the old jumper forwards
     over the mesh roams the client straight back. The managed client (phase 5) must restart the tunnel, or replace
     the peer, when it switches jumper; a plain client moves when the old jumper becomes unreachable.
   - Galera (found by the lab after a power cut): the MariaDB containers start `mariadbd` directly, so nothing ran
     `--wsrep-recover`. After an unclean stop every member started at `00000000:-1`, `pc.recovery` re-formed the
     cluster with that zero state, and every later joiner failed its SST/IST. Both compose files now run
     `galera_recovery` first; the lab kills all three members at once and checks the cluster state UUID.
4. **All jumpers active:** remove DNS failover and promotion; `HaNode.Endpoint` and `Draining`; statistics by
   location; per-node CoreDNS records in the lab.

   Implemented (phase 4), where it differs from the text above:
   - Removed: `regru.go`, `failover.go`, `Promote`, the exit check, `IsActiveNode`/`SetActiveCheck`, the config
     keys `priority`, `fail_threshold`, `min_failover_interval`, `auto_failover`, `on_promote`, `dns.regru.*` (the
     YAML loader ignores unknown keys, so old configs still load) and `POST /ha/promote/{id}` (v0 and v1).
     `heartbeat_timeout` stays, for the stats leader. The probe loop only records `LastProbe*`.
   - Old columns stay in the database unused: `HaState.active_node_id`, `changed_at`, `changed_by`, `exit_check_*`
     and `HaNode.priority` (still in the struct, so rows stay readable). An old node reads a frozen
     `active_node_id` during the upgrade and keeps its old statistics gating until it is upgraded. `GetHaNodes`
     orders by node id.
   - The coordinator deletes the exit check's probe peer and clears `HaProbePeer.ExitPeerIdentifier`; the column
     stays.
   - `PUT /ha/nodes/{id}` `{Endpoint, Draining}` (v0 for the UI, v1 with basic auth) sets both; `Endpoint` must be
     `host:port` or `""`. The status returns the stored `Endpoint` (`""` = automatic) and `EffectiveEndpoint`
     (`Endpoint`, else `PublicIp:<port>` from the first enabled server interface, the port as for the probe). The UI
     shows `EffectiveEndpoint` but sends back only `Endpoint`, so draining a node never pins the automatic endpoint
     (review fix; before, the status returned the effective value as `Endpoint`). The endpoint is not written into
     downloaded configs: a peer's endpoint stays the interface default or its own.
   - Draining only changes what the coordinator says (the HA page and the poll's `Draining`); acting on it is the
     managed client's job (phase 5). New guard: only a draining node can be removed, replacing "not the active
     node".
   - Statistics: the location loop also keeps the peers located here and whether this node is the stats leader
     (`domain.StatsLeader`: lowest node id with a heartbeat younger than `ha.heartbeat_timeout`); the collector
     asks `routing.Manager.WritesPeerStats`/`WritesInterfaceStats` per peer and per tick. Before the first location
     tick a node writes nothing. Ping checks are queued only for the peers this node writes. The in-memory
     traffic deltas apply to standalone servers too (the first tick after a start reports 0).
   - shortcut: a node's Prometheus keeps the last values of a peer that moved to another node; drop them on a
     location change if per-node scraping becomes important.
   - The `wg-reresolve*` client helpers stay in `deploy/ha/clients/`, documented as no longer needed.
5. **Linux managed client:** run, health loop, endpoint pinning, failover, auto-heal, poll, state cache, exit-set.

   Implemented (phase 5), where it differs from the text above:
   - Split tunnel always keeps the VPN subnets (the poll's `Subnets`), as the 2026-12-13 decision says ("like
     10.69.0.1/24 in the subnet mask"). Lab finding: a config whose only allowed IP is `0.0.0.0/0` otherwise routed
     nothing in split tunnel, so the jumper and exit pings failed, the client flapped between jumpers and never
     left split tunnel.
   - Code: `pkg/wgpclient/client.go` (the decisions, platform-free and unit-tested against a fake tunnel),
     `client_linux.go` (`wgp0`), `client_other.go` (stub; phase 6 adds `client_windows.go` and narrows its build
     tag). Calls to the coordinator run in the background, so a coordinator that is down never delays the 5 s
     health loop.
   - **New session on every jumper switch** (failover, draining, a changed preferred jumper or endpoint, and the
     endpoint pinning reset): one wgctrl call with `ReplacePeers` (the peer and its keys are gone) and
     `ListenPort: 0` (the kernel binds a new random port). The new port matters too: the old jumper still has the
     client as a peer with keepalive 25 s, and once its keys expire it initiates a handshake to the client's old
     address, which the client would accept and roam back to. Routes, addresses and DNS stay.
   - **Allowed IPs** follow the config instead of always being `0.0.0.0/0`: full tunnel = the config's allowed IPs,
     split = the same without default routes. Both minus the coordinator IPs (config and poll), every jumper IP and
     the current endpoint. A default route also leaves out the host's own networks (addresses of its other links),
     as wg-quick's `suppress_prefixlength 0` does; otherwise a full-tunnel host loses its LAN and SSH sessions from
     it. Explicit prefixes inside the LAN (like the lab's `192.168.77.50/32`) stay tunnelled. With exits but
     no default route in the config, "split tunnel" changes nothing.
   - **Exit health:** every exit's tunnel IP is pinged each tick (only VPN addresses are ever pinged), counted only
     while the jumper answers. "No usable exit" = every exit failed 3 times in a row, which also covers the
     jumper's fallback ending in unreachable (exit pings go over that jumper's `wgx`). One answer ends the split
     tunnel. Only a client that depends on an exit goes split: its own exit id, or `""` while the interface has a
     default exit (the poll's `Exits[].IsDefault`). With `none`, or `""` without a default exit, its traffic never
     uses an exit, so dead exits change nothing (review fix). Exit failover is retried every 3 failed ticks; any
     failed `PUT /client/exit` logs
     `exit failover impossible: coordinator unreachable`.
   - **Hysteresis:** a jumper that failed is skipped for 5 minutes; the client never moves back while its jumper
     works. A "full pass" = every jumper failed within those 5 minutes; then auto-heal deletes and recreates `wgp0`
     (backoff 5 s doubling to 5 min, reset by an answering jumper) and starts over at the first jumper in order.
     Draining moves at the next poll to the first non-draining jumper that did not fail recently, else stays.
   - The random exit at the first poll happens only when no state cache existed at start (so a later
     `exit-set default` sticks), and is retried with each poll until a `PUT` succeeds.
   - Before the first answer, a first start (no cache) waits for one poll attempt, so an exit host does not come up
     as a client while the coordinator answers. Without any answer it uses the config's endpoint, and the first
     host of the first non-default allowed IP as `JumperIp`.
   - `exit-set` takes an exit name or peer id (a name is resolved with a poll).
   - Not done: `--jumper`/`--exit`/`--mtu` overrides, `wgp-client status`, recreate on network change or wake from
     sleep (changes of the host's networks do update the allowed IPs within 5 s), the admin UI for
     `PreferredJumper`.
6. **Windows managed client.** (Replaced by InnoAccess on 2026-12-17, this code is gone: high-availability.md.)

   Implemented (phase 6), where it differs from the text above:
   - **Backend: WireGuard for Windows' tunnel service, as specified** (`wireguard.exe /installtunnelservice` with a
     generated `wgp0.conf`, WireGuardNT underneath). It is already what the lab and users install, and it brings
     routes (from the allowed IPs), addresses, MTU and DNS with it, so the client adds no dependency and no route or
     DNS code. Rejected: wireguard-go + wintun (ship `wintun.dll`, and write routes and DNS with winipcfg from the
     wireguard-windows module, a new dependency) and driving WireGuardNT directly through
     `golang.zx2c4.com/wireguard/windows/driver` (new dependency, plus the same route and DNS code).
   - **Jumper switch in place through the driver, not `wg.exe set`:** wgctrl talks to WireGuardNT on Windows, so the
     switch is the same `deviceConfig` call as on Linux (`ReplacePeers`, the peer and its keys are gone, and
     `ListenPort: 0`, a new random port). Routes and DNS stay. Changes of the allowed IPs or the MTU reinstall the
     tunnel service (the service applies them only at its start); a reinstall is a new adapter, so a new session
     too. A missing adapter (auto-heal, a stopped tunnel service) is reinstalled within 5 s.
   - **A Windows service, not a scheduled task:** `wgp-client install --config <file>` creates the service
     `wgp-client` (automatic start, restart after 10 s on failure, `golang.org/x/sys/windows/svc`, already a
     dependency) and starts it; `wgp-client uninstall` stops it, which removes `wgp0`, and deletes it. A stopped
     scheduled task is killed without cleanup; a service stops cleanly. In a console, `run` runs in the
     foreground.
   - `%ProgramData%\wgp-client` (state, `wgp0.conf`, log) gets a protected ACL: SYSTEM and Administrators only,
     because `wgp0.conf` holds the private key. The log is `wgp-client.log` there (one `.old` kept, rotated at
     service start above 10 MB), the tunnel service's own log is `wireguard.exe /dumplog`.
   - A `/0` in the allowed IPs is written as its two `/1` halves: WireGuard for Windows turns its kill switch on
     for a single peer with a `/0`, which would block the direct poll to the coordinator and the LAN.
   - The host's own networks are the addresses of the interfaces that are up (`net.Interfaces`, without `wgp0`).
   - No exit mode on Windows (user decision): an exit host's poll answer only logs an error.
   - Not done, as on Linux: the overrides, `status`, recreate on network change or wake from sleep.

**Upgrade runbook:**
1. Coordinator.
2. `wgp-client` on each exit host, **alongside** its old wg-quick `wg0`. Replies of `wg0` flows have ctmark 0 and use
   the main-table `wg0` route.
3. The jumpers, one at a time.
4. Remove wg-quick from the exits. The coordinator strips the old marker once every jumper reports the new version.

Each phase updates the user docs (`high-availability.md`, `routing-policy.md`, a new `client.md`) and the UI it
touches:
- the HA page loses Promote and gains Endpoint and Draining;
- the Routing page shows the default exit, exit health per jumper and slots, and a client table (managed, location,
  assigned and effective exit).

## Lab (`test/ha-vagrant`)
- VMs:
  - infra, coordinator (`orchestrator`), node-a, node-b;
  - exit-a and exit-b, now running `wgp-client`;
  - client-linux (managed);
  - **client-linux2 (new): plain wg-quick, endpoint `b.lab.test`;**
  - client-win (managed).
- CoreDNS serves static `a.lab.test` and `b.lab.test`. The fake reg.ru goes in phase 4.
- Scenarios:
  1. Both jumpers serve: client-linux is on A, client-linux2 on B. Ping works both ways across the mesh, and between
     two clients on one jumper while their exit is down.
  2. With exit-a as default, both clients egress .20. After `wgp-client exit-set exit-b` on client-linux, it gets
     .21 and client-linux2 stays on .20. With `none`, client-linux egresses with its own lab IP.
  3. Bypass and blackhole lists still apply (the current routing scenario, adapted).
  4. Jumper failover: node-a drops client-linux's WireGuard traffic. client-linux moves to B within about 20 s, logs
     it and does not flap back. Its egress is unchanged, and client↔client ping works within a few seconds.
  5. Exit failover: exit-b's tunnel to node-a goes down. client-linux, assigned exit-b and on A, picks another exit.
     A plain client assigned exit-b falls back to the default without any DB write.
  6. Coordinator down: tunnels, jumper failover and client↔client keep working, and an exit change fails with the
     clear log line.
  7. Auto-heal: delete `wgp0` on client-linux, and it comes back.
  8. Windows managed client: connects, jumper failover.

## Rationale
- **Client-side jumper choice instead of DNS:** a WireGuard endpoint switch is instant; DNS with a 3600 s floor is
  not. Static records per jumper need no DNS API at all.
- **Coordinator-driven exit choice:** the jumper enforces the exit, so it has to know the choice. Asking the
  coordinator keeps one source of truth (the replicated DB) and one address per client. While the coordinator is
  down, choices are frozen. The jumpers' effective-exit fallback still routes around a dead exit. This is accepted,
  because the coordinator is a clean host.
- **Interface per link:** WireGuard cannot route to a peer by anything but the destination address. Separate
  interfaces make every choice a plain kernel route or rule, managed by the policy code we already have.
- **Exits connect to every jumper:** internet traffic does not cross the mesh, the mesh can be simple
  point-to-point, and the old "exit only reaches the active node" deadlock and its probe exception disappear.
- **Location from handshakes:** jumpers already see who handshakes with them, and the DB replicates it. The client
  is not trusted to report its location.
- **Client API keyed by the WireGuard key:** nothing new to issue, leak or revoke.

**Rejected:**
- *One tunnel address per exit on each client:* it needs no signalling, but it means wider subnets and changing every
  existing config.
- *GRE or IPIP inside `wg0` to pick the exit:* it saves interfaces and ports, but costs MTU and is hard to debug.
- *A routing daemon (BGP or Babel) for the mesh:* not needed while every jumper reaches every other.
- *A single `wgm` interface with location-based allowed IPs:* fewer interfaces and ports, but peer allowed IPs would
  churn on every client move, and the mesh would follow a different mechanism from exits. Point-to-point keeps
  "routes decide" everywhere.
- *Storing plain-client exit reassignments:* the computed effective exit needs no writes and nothing to revert.
