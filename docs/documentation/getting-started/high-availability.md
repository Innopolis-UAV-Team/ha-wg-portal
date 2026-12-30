WireGuard Portal can run as a high availability (HA) cluster: two or three WireGuard **nodes** (jumpers) at
different sites serve the users, and a separate **orchestrator** (the coordinator) runs the web UI, the control
plane and the client API. **All nodes serve users at the same time.** Each node has its own static DNS record (for
example `a.vpn.example.com`, `b.vpn.example.com`), and a client connects to one of them. Each party keeps a full
copy of the database, replicated with MariaDB Galera.

The design and its rationale are documented in [docs/design/ha.md](https://github.com/h44z/wg-portal/blob/master/docs/design/ha.md)
and [docs/design/jumpers.md](https://github.com/h44z/wg-portal/blob/master/docs/design/jumpers.md).

```
admin ──https──> portal.example.com ──> ORCHESTRATOR  (UI, API, client API, probes)
                                              │ Galera (mutual TLS)
              ┌───────────────────────────────┼───────────────────────────────┐
users ─udp─> a.vpn.example.com ──> NODE A    b.vpn ──> NODE B    c.vpn ──> NODE C
                                   └══════ wgm mesh between all nodes ══════┘
```

## How it works

- **Roles.** The same binary runs in one of three roles (`ha.role`):
    - `standalone`: today's single instance, the default.
    - `orchestrator`: web UI, peer expiry and LDAP sync, health probes and the client API. It never touches
      WireGuard.
    - `node`: applies the replicated database to its kernel every `reconcile_interval` and has no public UI.
- **Every node serves.** All nodes run the interface with the same key, port and peers, so a client can connect to
  any of them with the same config. There is no active node, no promotion and no DNS failover: a client's
  endpoint decides its node. Plain WireGuard clients keep the endpoint of their config; the managed client
  InnoAccess switches nodes itself.
- **Endpoint.** Every node has an `Endpoint` (`host:port`, default `<public IP>:<client port>`), set on the
  *High Availability* page to the node's static DNS record. It is what plain clients' configs can use. The page
  shows the effective endpoint, marked *auto* while none is set; `GET /ha/status` returns the setting as `Endpoint`
  (`""` when unset) and the effective one as `EffectiveEndpoint`. The client API always hands out the public IP,
  because a name cannot be resolved while the tunnel is down.
- **Draining.** A draining node keeps serving, but managed clients move away from it and pick it last. Drain a node
  before you remove it (the UI and the API refuse to remove a node that is not draining).
- **Health probe.** The orchestrator connects to every node's *public IP* with an in-process WireGuard client
  (the probe peer it creates per server interface) and requests `ha.probe_url` (by default the orchestrator's own `/api/v1/client/ip`) through the tunnel.
  The node is healthy when the observed egress IP equals the **node's own public IP**. The result is information:
  it is shown on the *High Availability* page and sent to managed clients (`Healthy`), and never changes routing.
    - The probe connects to the port of the interface's default peer endpoint (what users connect to), or to
      the listen port when the endpoint has no port. A port forward in front of WireGuard is therefore probed
      through, like a user would connect. If the interface has an [AmneziaWG](#networks-that-block-wireguard)
      profile, the probe uses it and that port instead, because a network between the orchestrator and a node may
      block plain WireGuard. `51801-51809/udp` must then be reachable from the orchestrator too.
    - Place the orchestrator in the same network region as your users, so a node that is blacklisted for them
      also shows as failing.
    - The node must NAT the tunnel traffic (for example a `PostUp` masquerade rule).
    - The probe peer never uses an [exit](routing-policy.md), so a node is judged by its own reachability only.
- **Exit health** is per node and shown under *Routing*. The old exit check through the active node is gone; the
  orchestrator deletes its probe peer (`ha-probe-exit ...`).
- **Mesh.** Every node has one WireGuard interface `wgm<j>` per other node j, a point-to-point link without
  addresses that carries traffic between clients on different nodes:
    - key: `<ha.data_dir>/mesh.key`, created on the node's first start (mode 600); the public key is published
      with the heartbeat (`MeshPublicKey`);
    - on node i, `wgm<j>` listens on `51700 + j` and its one peer, node j, is at `<j's public IP>:51700 + i`,
      with allowed IPs `0.0.0.0/0` and `::/0` and a keepalive of 25 s; the MTU is the smallest of the server
      interfaces;
    - between two nodes that both support it, the link is disguised as AmneziaWG, because some networks and
      providers block WireGuard between servers too. There is nothing to configure: both ends derive the
      disguise from their mesh keys, and the ports between the nodes stay the same. `wgm<j>` then listens on
      `51600 + j` and sends to a translator on `127.0.0.1` inside wg-portal, so `wg show` shows a loopback
      endpoint. A link to an older node stays plain WireGuard;
    - each node's public IP must be reachable from the other nodes on its published mesh range
      (`51701-51763/udp`). There is no multi-hop: if the link between two nodes is blocked, their clients cannot
      reach each other;
    - the *High Availability* page shows every link as *up*, *down* or *unknown* (`MeshLinks` in `GET /ha/status`).
      Nodes report the last handshakes of their links with the heartbeat; a link is down once one of its nodes has
      seen none for 3 minutes, so a break shows up 1 to 3 minutes late.
- **Client location.** Every 5 s each node records the handshakes its kernel sees (server interfaces and `wgx`)
  in the replicated `HaPeerSession` table, and locates every client on the node with the freshest handshake. A
  client located on another node j gets an overlay route `<its address>/32 dev wgm<j>` (and its networks), so the
  other clients reach it through the mesh. A client that moves to another node is reachable from everywhere
  again after about 5–10 s; on its new node at once, because a node treats a peer whose own handshake is newer
  than the database's as local. Idle clients without keepalive are located nowhere until they send traffic.
  The node clocks must be in sync (NTP), because handshake times of different nodes are compared. A node that
  sees another node's clock more than 5 s off logs a warning once: `the clock of another HA node is off`.
- **Statistics.** A peer's status, metrics and ping checks are written by the node it is located on, so nodes never
  overwrite each other. Peers located nowhere and the interface statuses are written by the node with the lowest
  node id among those with a heartbeat younger than `heartbeat_timeout`. Traffic rates come from the writer's own
  previous reading, so a client moving between nodes shows no traffic spike. The interface traffic is that one
  node's kernel. *Connections seen by* on the Interfaces page shows one node's kernel view.
- **Orchestrator down.** Nodes keep serving users from their local database copy and keep writing statistics.
  Only admin work, peer expiry, LDAP sync and the client API pause.

## Requirements

- MariaDB 10.6+ (the compose files use 11.4) on every party. wg-portal must use `database.type: mysql`.
- The WireGuard listen ports of all server interfaces open on the nodes, for users and the health probes, and the
  UDP ranges `51901-51963` (exits) and `51701-51763` (mesh), which the node compose publishes. The mesh range
  must be reachable between the nodes' public IPs. With [AmneziaWG](#networks-that-block-wireguard) also
  `51801-51809/udp`, and with [WebSocket over TLS](#networks-that-block-udp) `443/tcp`, for users. Port `443/tcp` must be
  unused on the nodes in any case: the node compose publishes it.
- Galera ports open between all parties: `4567/tcp+udp`, `4568/tcp` and `4444/tcp`. The traffic is
  authenticated and encrypted with certificates from the cluster CA.
- One static DNS record per node (for example `a.vpn.example.com` → node A's public IP), created once by hand at
  any DNS provider. No DNS API is needed, and the TTL does not matter.
- The orchestrator plus at least two nodes, so Galera keeps quorum (3 members) when one party fails.

## Setup

### 1. Orchestrator

Copy `deploy/ha/docker-compose.ha-orchestrator.yml` and `deploy/ha/initdb/` to the orchestrator host and
create a `.env` file:

```
PUBLIC_IP=198.51.100.10               # Galera address of the orchestrator
DB_PASSWORD=...
DB_ROOT_PASSWORD=...
SST_PASSWORD=...
ENCRYPTION_PASSPHRASE=...             # encrypts keys in the database, handed to the nodes when they join
EXTERNAL_URL=https://portal.example.com
UI_BIND=127.0.0.1:8888                # optional, this is the default
```

Then run `docker compose -f docker-compose.ha-orchestrator.yml up -d`. On its first start, `ha-init` creates
the cluster CA in `./data/ha` and MariaDB bootstraps a new cluster. Put the UI behind HTTPS
(see [Reverse Proxy](reverse-proxy.md)): nodes join through it.

The orchestrator does not use host networking. Only the Galera ports are published on all addresses. The UI
is published on `UI_BIND`, by default on the loopback address only. If the reverse proxy runs in a container
on the same host, either set `UI_BIND` to the Docker bridge address (for example `172.17.0.1:8888`), or attach
the `wg-portal` service to the proxy's network and proxy to `wg-portal:8888`. Ports that Docker publishes
bypass host firewalls such as ufw; to restrict the Galera ports to the node addresses, use the `DOCKER-USER`
chain.

!!! warning
    Back up `./data/ha/ca.pem` and `./data/ha/ca-key.pem`. A copy is also stored, encrypted, in the database
    (see *Replacing the orchestrator*).

Create the WireGuard server interface in the UI as usual:

- Set the peer default endpoint to the DNS record of the node new clients should use, for example
  `a.vpn.example.com:51820`. A peer's own endpoint can name another node.
- Add NAT and forwarding rules to `PostUp`/`PostDown`. The masquerade rule is required: on the nodes, the
  interface lives in a container network namespace, and Docker only NATs traffic from the container's own
  address. The `FORWARD` rules keep the same rules working on hosts whose `FORWARD` policy is `DROP`. Without
  them, handshakes work, but no traffic passes and every health probe fails:

  ```
  PostUp:   iptables -I FORWARD -i %i -j ACCEPT; iptables -I FORWARD -o %i -j ACCEPT; iptables -t nat -A POSTROUTING -s 10.11.12.0/24 ! -d 10.11.12.0/24 -j MASQUERADE
  PostDown: iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; iptables -t nat -D POSTROUTING -s 10.11.12.0/24 ! -d 10.11.12.0/24 -j MASQUERADE
  ```

The orchestrator creates the health probe peer (`ha-probe ...`) on its own. Do not delete it.

### 2. Nodes

In the UI, open *High Availability* and click **Create join token**. Alternatively, an admin can request one
through the API: `POST /api/v1/ha/join-tokens` with basic auth.

On each node, copy `deploy/ha/docker-compose.ha-node.yml` and run:

```
WG_PORTAL_HA_ORCHESTRATOR_URL=https://portal.example.com \
WG_PORTAL_HA_JOIN_TOKEN=<token> \
docker compose -f docker-compose.ha-node.yml up -d
```

What happens on the node:

1. `ha-init` registers the node at `POST /api/v1/ha/register`. The node ID is the hostname and the public IP
   is the caller IP the orchestrator sees at `/api/v1/client/ip`; override them with `WG_PORTAL_HA_NODE_ID` and `WG_PORTAL_HA_PUBLIC_IP`.
2. It receives a node certificate, the cluster members and the database credentials, and writes them to
   `./data/ha`.
3. MariaDB joins the cluster and copies the database (SST).
4. wg-portal brings up all interfaces and peers.

The token is only needed for this first start. Join one node at a time.

Nodes do not use host networking either. A small `net` service owns the network namespace that `mariadb` and
`wg-portal` share, so the WireGuard interfaces, routes and firewall rules live there and survive restarts and
upgrades of both services. What this means:

- **Ports.** `net` publishes the Galera ports, the WireGuard ports in `WG_PORTS` (`.env`, default `51820`) and the
  fixed ranges `51901-51963/udp` (exits, `51900 + slot`), `51701-51763/udp` (mesh, `51700 + mesh index`) and
  `51801-51809/udp` plus `443/tcp` (transports against blocking). The ranges are fixed, so adding exits or
  transports never recreates `net`.
  List every listen port of the cluster's server interfaces as one range, for example `WG_PORTS=51820-51829`.
  A node without the port of an interface fails its health probes. Changing `WG_PORTS` recreates the
  containers, so the node's tunnels drop for a moment: change one node at a time. Ports that Docker publishes
  bypass host firewalls such as ufw; use the `DOCKER-USER` chain to restrict them.
- **Restarts.** Restart the node with `docker compose restart` or `up -d`, never the `net` container alone with
  `docker restart`: the other containers would keep running in its old, unreachable namespace.
- **Inspecting.** `wg show` (`wg0`, `wgx<slot>`, `wgm<j>`), `ip rule` and `iptables` on the host do not show the
  node's state. Run them in the
  container, for example `docker compose -f docker-compose.ha-node.yml exec wg-portal wg show`.
- **rp_filter.** `net` sets `net.ipv4.conf.all.rp_filter=2` (loose): replies from exits arrive on `wgx` with
  internet source addresses. `/proc/sys` is read-only inside the container, so it is set there.
- **Client isolation.** Use realms to separate groups of clients: see *Realms* in
  [Exit nodes and routing policy](routing-policy.md). Without realms, keeping clients apart takes two rules in `PostUp`. A DROP in the filter table only covers
  clients on the same node: wg-portal's own chain comes first and accepts the mesh (`wg0 <-> wgm+`). Clients on
  other nodes need the DROP in the mangle table, which is evaluated before it:
  `iptables -I FORWARD -s 10.11.12.0/24 -d 10.11.12.0/24 -j DROP; iptables -t mangle -A FORWARD -i wg0 -o wgm+
  -s 10.11.12.0/24 -d 10.11.12.0/24 -j DROP`. To separate two subnets, add both rules for each direction. `PostUp`
  only runs when the interface is created, so also run new rules once on every running node.
- **Egress.** Tunnel traffic leaves with the host's address, like before. Peers are not reachable from the
  host's other networks, because these networks have no route into the container. IPv6 egress needs
  `enable_ipv6` on the compose network.

!!! note "Nodes joined with host networking"
    A node that joined with an older compose file keeps its config and database. Stop it with
    `docker compose down`, delete its old interfaces on the host (`ip link del wg0`, or reboot the host), then
    start it with the new compose file. The old interface would block the WireGuard port otherwise. Switch
    one node at a time.

The node serves users as soon as it is up. Create its static DNS record and set it as the node's endpoint on the
*High Availability* page.

### 3. Clients

A plain WireGuard client connects to the node its config's endpoint names, and stays there. To move it, change
its endpoint to another node's record (or switch the tunnel to a second config). Clients of other nodes reach it
through the mesh.

- **Spread clients** by giving them different endpoints, for example with the interface's peer default endpoint
  when you create them, or per peer.
- **When a node fails**, its plain clients are down until the node is back or they switch endpoint. The managed
  client InnoAccess (below) does this switch on its own.
- The re-resolve helpers in `deploy/ha/clients/` (`wg-reresolve*`) belonged to the DNS failover and are no longer
  needed: the records are static. They do no harm where installed.

### Managed client (Linux)

The Linux client is **InnoAccess for Linux** (repository `Innopolis-UAV-Team/InnoAccess-linux`), the command
`innoaccess`: a systemd service per tunnel, or a container that other containers send their traffic through. It
runs the tunnel itself and picks the node. It needs the peer's **managed config**: the normal config download,
which carries the `# wgp-coordinator*` lines (see *Client API*). Ubuntu with systemd-resolved; for Windows see
*Managed client (Windows)* below. It replaces `wgp-client`, which is gone.

A config without those lines works too:

- **`innoaccess install --coordinator https://<portal>`** makes it managed. It fetches the coordinator's public key
  (`GET /api/v1/client/key`, trusting the TLS certificate like the browser does) and writes the coordinator lines
  into its copy of the config, once.
- **Without the flag**, `install` asks for the address if the config has no coordinator lines and there is a terminal. An empty
  answer, `--coordinator none`, or no terminal leaves the config plain: the config's endpoint, allowed IPs and DNS, kept up and recreated
  if deleted, but without node failover or exits (there is no coordinator to ask).

Install (the tunnel "office", started now and at boot); later, `innoaccess update` installs the latest release:

```
curl -fsSL https://api.minio.innospector.ru/wgp-client/innoaccess/linux/install.sh | sudo sh -s -- --config office.conf
```

Stop wg-quick for the same peer first (`systemctl disable --now wg-quick@wg0`): both would use the same key.
Moving from `wgp-client`: `systemctl disable --now wgp-client`, then `innoaccess install --config
/etc/wgp-client/wgp.conf --name <tunnel>`; delete `/usr/local/bin/wgp-client`, `/etc/systemd/system/wgp-client.service`
and `/etc/wgp-client` afterwards.

What it does:

- **Tunnel.** It creates `ia-<tunnel>` with the config's key and addresses. It routes the config's allowed IPs into it as
  routes in the main table and sets the config's DNS servers on it as the default for all lookups
  (`resolvectl`, like wg-quick). The coordinator's addresses and every node's public IP are cut out of the allowed
  IPs, so the poll and the tunnel itself never go through the tunnel. A default route (`0.0.0.0/0`, `::/0`) also
  leaves out the host's own networks, as wg-quick does, so the LAN and an SSH session from it keep working.
  Stopping the service removes `ia-<tunnel>`.
- **Poll** every 30 s, directly to the coordinator. The last signed answer is cached in
  `/var/lib/innoaccess/<tunnel>.json`, so the client starts and fails over with the coordinator down. On its very
  first start it waits for one poll attempt; without any answer it uses the config's endpoint.
- **Node choice.** At start: the client's preferred node if it has one (there is no UI for it yet), else a
  random healthy one.
  Every 5 s it pings the node's tunnel address (the first address of the server interface), which is answered by
  whichever node it is on. After 3 failed pings in a row it switches to the next node: preferred first, then the
  healthy ones, then the others, draining ones last. A node that failed is skipped for 5 minutes, and the client
  does not move back while its current node works. A node with extra IPs (a second interface, set by the admin) is
  tried at each of them in turn before the client leaves it. Each switch starts a new WireGuard session on a new local
  port: all nodes share one key, so the old node could otherwise pull the client back.
- **Endpoint pinning.** If WireGuard roams the endpoint to another node, the client resets it (with a new session).
- **Draining.** At the next poll after a node is set to draining, its clients move to another node.
- **Auto-heal.** When every node failed, it deletes and recreates the tunnel, with a backoff from 5 s to 5 minutes. A
  deleted tunnel interface is recreated within 5 s.
- **Exits.** It pings the tunnel address of every exit every 5 s. Without an assigned exit, it picks a random
  healthy one at its first poll. When its exit fails 3 times while the node answers, it assigns the next answering
  exit (`PUT /client/exit`). When no exit answers, it drops the default routes (split tunnel): internet traffic
  leaves from the client's own connection until an exit answers again. A plain client in that situation is blocked
  instead. Exit `none` is split tunnel too. This only applies while the client's traffic uses an exit: its own, or
  the interface's default exit when it has none of its own. Without either, dead exits change nothing.
- **`innoaccess exit-set <exit name|none|default>`** sets the exit; the service polls at once.
- **`innoaccess jumper-set <node|any>`** sets the node the client prefers (the admin can set it on the Routing page
  too; the last write wins). Servers that talk to each other on one node avoid a hop between nodes. It moves there at
  once; after a failover it comes back only at night (03:00-05:00 local time, at most once an hour, when the
  coordinator sees the node healthy), as the move drops the session for a moment. `any` leaves it to the coordinator.
- **`innoaccess exits`** lists the exits: tunnel IP, the public address their traffic leaves from, health (the exit
  polled within 90 s), which is the default and which is yours. **`innoaccess poll`** prints the coordinator's answer.
- **`innoaccess down`** stops the tunnel and keeps it down after a reboot; **`innoaccess up`** starts it again.
  **`innoaccess status`**: node, transport, exits, handshake.

Commands take the tunnel's name, or use the running or only one. `poll`, `exits`, `exit-set` and `jumper-set` also take
`--config <file>` instead, for a config that is not installed.

Logs: `journalctl -u innoaccess@<tunnel>` (in Docker: `docker logs`). The lines to look for:

| Line | Meaning |
|------|---------|
| `using jumper node-a (198.51.100.11:51820)` | the first node at start |
| `FAILOVER jumper node-a (...) -> node-b (...): 3 pings to 10.11.12.1 failed` | node switch; also `node-a is draining`, `preferred jumper changed`, `endpoint changed` |
| `endpoint roamed to X, reset to Y` | WireGuard followed a packet from another node; reset |
| `AUTO-HEAL: every jumper failed, recreating the tunnel` | every node failed |
| `exit failover: <id> -> <id> (<name>)` | a new exit is being assigned |
| `exit failover impossible: coordinator unreachable` | the coordinator did not answer; the node's own exit fallback still applies |
| `NO EXIT: split tunnel until an exit is back` / `exit back: full tunnel again` | the split tunnel fallback |
| `poll failed, keeping the last known configuration` | the coordinator is down; everything else keeps working |
| `FAILOVER address node-a (198.51.100.11:51820) -> 203.0.113.11:51820: ...` | the node's next extra IP |
| `AUTO TRANSPORT: every jumper failed over plain, trying awg` | `auto` moves to the next transport; `... offline, keeping it` when the coordinator did not answer either |

Inspect with `wg show ia-<tunnel>`, `ip route show dev ia-<tunnel>` and `resolvectl status ia-<tunnel>`.

### Managed client (Windows)

The Windows client is **InnoAccess**, an app of its own (repository `Innopolis-UAV-Team/InnoAccess`, a fork of WireGuard
for Windows). It runs the same core as InnoAccess for Linux in its tunnel service: node failover, exits and the transports, as
described above. There is no exit mode on Windows. Administrators only.

Install the [latest MSI](https://api.minio.innospector.ru/wgp-client/innoaccess/windows/innoaccess-amd64-latest.msi); it works next to WireGuard for Windows and updates itself. Then
*Import tunnel(s) from file*, pick the downloaded config and *Activate*. A config without the coordinator lines, such as one downloaded before HA was set up, asks for the
portal's address and becomes managed; with an empty address it stays a plain WireGuard tunnel. The status pane shows the node, the health of
nodes and exits, and two drop-downs, usable before connecting too: *Connect over* (*Automatic*, the default, WireGuard, AmneziaWG or HTTPS) and *Exit*.

`innoaccess-cli`, in an administrator console, does the same:

| Command | |
|---------|---|
| `innoaccess-cli list`, `status [<tunnel>]` | the tunnels; node, transport, traffic and exits of one |
| `innoaccess-cli import [--coordinator <url>] <file>` | store a config under its file name, replacing a tunnel of that name (its transport is kept); `--coordinator` as on Linux |
| `innoaccess-cli connect [<tunnel>]`, `disconnect`, `remove <tunnel>` | connected or not is kept over a reboot |
| `innoaccess-cli exits [<tunnel>]`, `exit-set <exit\|none\|default> [<tunnel>]` | as on Linux, at once |
| `innoaccess-cli jumper-set <node\|any> [<tunnel>]` | as on Linux; also *Preferred node* in the window |
| `innoaccess-cli transport-set <auto\|plain\|awg\|tls> [<tunnel>]` | see *Networks that block WireGuard*, *Networks that block UDP* and *Choosing the transport automatically* |
| `innoaccess-cli log [-f]` | the log, with the lines of the table above |

Without `<tunnel>` they take the connected tunnel, or the only one.

What it does differently from Linux:

- The tunnel's interface has the config's name and stays while the tunnel is active. When the chosen transport cannot
  start, it has no peer: traffic waits, it neither goes out as plain WireGuard nor beside the tunnel.
- DNS is locked to the config's servers while the tunnel is active. There is no kill switch for managed configs.

It replaces the Windows `wgp-client` (tray and `wgp-client-setup.exe`), which is discontinued. To move over: download the
config again or take it from `%ProgramData%\wgp-client\configs`, uninstall wgp-client in *Apps & features*, then import
the config into InnoAccess. Never run both with the same config: they would take the connection from each other.

### Networks that block WireGuard

Some networks recognise WireGuard and block it. The nodes can accept AmneziaWG as well: the same tunnel, with its
packets padded and masked. Plain WireGuard keeps working next to it.

- **Turn it on:** UI → edit the server interface → *Against blocking* → *Generate a new profile*, then save. Every node
  then listens on one more UDP port for this interface, the first free one of `51801-51809`. The interface, the peer
  defaults and every peer need an MTU of at most `1420 - S4` (an unset one counts as 1420); the error names what is too
  large. With `S4 = 16` that is 1404.
- **Managed clients** use it on their own with `auto` (see below), or once the user chooses it: `innoaccess transport-set awg` (as root on Linux), or *Connect over*
  in InnoAccess (`innoaccess-cli transport-set awg`). `transport-set plain` goes back. They learn the profile from the coordinator, and before their
  first contact from the config (`# wgp-transport` and `# wgp-jumper` lines), so download the config after turning it on
  for users who may not reach the coordinator. After a change of the profile, such users on Linux also delete
  `/var/lib/innoaccess/<tunnel>.json`, the last answer of the coordinator, which wins over the config.
- **AmneziaWG apps** (Android, iOS, Windows) that support header protection (AmneziaWG 3): download or scan the config in
  the *AmneziaWG* style of the peer dialog. It holds one node, like any plain config.
- **Changing the profile** disconnects these apps until they get the new config. Managed clients follow at their next
  poll.
- A peer's details show `awg` or `plain` and the client's real address. On the node, `wg show` shows a `127.64.x.y`
  address for such a client; the log line `transport session awg <client> -> 127.64.x.y:port` tells who it is.
- AmneziaWG costs throughput: about 530 Mbit/s per node in our lab (2 vCPU), shared by its AmneziaWG clients, against
  3 Gbit/s for plain WireGuard.
- AmneziaWG connections go through the `wg-portal` container, so restarting it interrupts them for some seconds. Plain
  WireGuard is not affected.

### Networks that block UDP

Some networks let only web traffic through. For those, the nodes can carry the tunnel in a WebSocket over TLS on TCP port
443. To the network it looks like Chrome visiting a web site, and whoever opens the node's address in a browser sees one:
a page with cat photos. Only managed clients can use it. It is the slowest way in (TCP inside TCP, worse on lossy links),
so try AmneziaWG first.

1. Give every node a DNS name that points to its public IP. The name is visible to the network, and every name with a
   public certificate is listed in public logs: choose one that fits a web site, without "vpn" in it.
2. UI → High Availability → *TLS host*, per node. If the node's endpoint already has a name, that one is used.
3. UI → edit the server interface → *Against blocking* → *WebSocket over TLS*, then save.
4. Open `https://<TLS host>/` for each node: the cats mean that it works.

- **Certificates** come from Let's Encrypt by themselves, with the first connection (some seconds) and before they
  expire; turning this on accepts its terms of service. Let's Encrypt must reach the node on port 443. To use another
  certificate, put `cert.pem` (with the chain) and `key.pem` into `./data/ha/tls/` on the node; a renewed file is used at
  once. Clients must trust its CA.
- **Managed clients** choose it with `transport-set tls`, or *Connect over* → *HTTPS* in InnoAccess. As with AmneziaWG,
  download the config again for users who may not reach the coordinator.
- **Your own web site:** put it into `./data/ha/www/` on the node (with an `index.html`, and a `404.html` if you like) and
  restart `wg-portal` there. Recommended: the built-in page is the same on every installation, so it can be recognised.
- **Speed** in our lab, one client through two nodes to another client: about 470 Mbit/s down and 270 up, AmneziaWG 410
  and 360, plain WireGuard 1260 and 940. The lab loses no packets; a bad network hurts TLS much more than the others.
- **The secret path** decides who reaches WireGuard. Turning the setting off, saving, and turning it on again makes a new
  one; managed clients get it with their next poll.
- If a node's log says `no TLS certificate from Let's Encrypt`, check the name's DNS record and port 443.

### Choosing the transport automatically

`auto` tries plain WireGuard, then AmneziaWG, then TLS, as far as the nodes offer them. It moves to the next one when no
node answers over the current one (about 30 s with two nodes) **and the coordinator answered meanwhile**, and goes back
to the first after the last. The coordinator is reached outside the tunnel, so its answer tells a blocked transport from
a host that is offline (Wi-Fi gone, sleep, captive portal): offline, it keeps the transport. The one that
worked is remembered (`/var/lib/innoaccess/<tunnel>.transport` on Linux, next to the cached answer on Windows), so the
next start begins with it. It stays on a heavier transport while that works, also after the block is gone; choosing
another transport and then `auto` again starts over with plain WireGuard.

- **Windows:** the default for every tunnel without a choice (*Connect over* → *Automatic*).
- **Linux:** `innoaccess transport-set auto`; the default stays plain WireGuard.
- The log says `AUTO TRANSPORT: every jumper failed over plain, trying awg` at each step, and `... but the coordinator
  did not answer meanwhile either: offline, keeping it` when it stays.
- If the coordinator is down too, `auto` stays on the transport it has until the coordinator is back.

### Client API

The orchestrator (and a standalone server) serves a small API for the managed client InnoAccess, on the same
listener as the UI:

- `GET /api/v1/client/ip` returns the caller IP. It is the default `ha.probe_url`, and nodes use it in `-ha-init`
  to detect their public IP.
- `POST /api/v1/client/poll` and `PUT /api/v1/client/exit` are signed with a key derived from the peer's WireGuard
  key and the coordinator key, which is generated on the first start. A disabled or expired peer is rejected.

Downloaded peer configs then carry `# wgp-coordinator`, `# wgp-coordinator-ip` and `# wgp-coordinator-key`
comment lines; wg-quick ignores them.

- **Expose only `/api/v1/client/*` publicly** in your reverse proxy if the UI should not be public. Nodes also
  need `/api/v1/ha/register` to join.
- **Set `web.trusted_proxies`** to the proxy's address (or `PRIVATE`). Otherwise `/client/ip` returns the proxy's
  address, and a node would join with it as its public IP, which breaks Galera.

## Migrating an existing installation

An existing standalone installation (SQLite) is imported into the cluster database. Server keys and peers
stay the same, so clients keep their configs. They keep connecting to the endpoint in their config.

1. **Check the client endpoint.** If the interface's peer default endpoint is an IP address, change it to a DNS
   name and click *Apply peer defaults*, then hand out new client configs. Existing peers keep the endpoint they
   were created with. If it is already a DNS name, clients need no change.
2. **Lower the TTL.** A day before the migration, set the TTL of that record to 60s, so it can follow the
   migration to the node that should serve the existing clients.
3. **Prepare the orchestrator.** Set up the orchestrator as above, but **do not start wg-portal yet**.
    - Use the `encryption_passphrase` of the old installation. If it never had one, keep
      `ENCRYPTION_PASSPHRASE=` empty, or set a new passphrase to encrypt the keys from now on: the import
      encrypts all keys and API tokens that the old installation stored in plain text.
    - Start only the database: `docker compose -f docker-compose.ha-orchestrator.yml up -d mariadb`.
4. **Stop the old wg-portal and import its database.** WireGuard keeps running in the kernel, so users stay
   connected while wg-portal is stopped.
    - Copy its `data/sqlite.db` to the orchestrator's `./data/` directory.
    - Run `docker compose -f docker-compose.ha-orchestrator.yml run --rm wg-portal -ha-import /app/data/sqlite.db`.
    - A temporary copy of the file is upgraded to the current schema first, so the original stays
      untouched and older v2 versions can be imported.
    - The import refuses to write into a database that already contains data. Run it before the
      orchestrator's first start.
5. **Start the orchestrator:** `docker compose -f docker-compose.ha-orchestrator.yml up -d`. Users, including
   the admin account and its password, are the ones from the old installation.
   Once the UI shows the interfaces and peers, **delete `./data/sqlite.db`** from the orchestrator. The import
   never changes the source file: if the old installation had no passphrase, it holds every private key in
   plain text, and `./data/` is the directory you back up for the cluster CA.
   **Before the first node joins**, check the interface (hooks run on every node, in the node's container):
    - **Listen port.** If Docker published the old server under another port (`41489:41488`), set the
      interface's listen port to the port in the client configs and `WG_PORTS` on the nodes to the same value.
    - **Hooks.** An `ip rule add` without a priority lands before the overlay rule 5100 and breaks the mesh on
      every node that starts after it: give it `priority` above 5220, or drop it. Rules for the interface's own
      table are added by wg-portal. Replace host-specific parts (another Docker network's gateway, `ipset`
      sidecars) with [routing policy](routing-policy.md) lists and the DNS forwarder.
6. **Join the nodes.** They come up with the old server key, port and peers and serve at once. Point the old
   record at one of them (it stays a static record from then on) and create one record per node.
7. **Reuse the old server, if you want.** Stop its old wg-portal and move `sqlite.db` off the server into a
   protected backup, or delete it (it may hold all keys in plain text). Then join it as a node. Delete its old
   interface before the first start (`ip link del wg0`): the node brings up its own copy in the container, and the
   old one would block the port.

!!! note
    If the portal URL changes, passkeys (WebAuthn) registered under the old domain stop working. Users can
    register them again.

`-ha-import` only reads SQLite files. For an installation on MySQL, Postgres or MSSQL, move the data with
that database's own tools.

## Operations

| Task | How |
|------|-----|
| Set a node's endpoint | UI → High Availability → pen icon, or `PUT /api/v1/ha/nodes/{nodeId}` with `{"Endpoint": "b.vpn.example.com:51820", "Draining": false}` (`""` = public IP and client port) |
| Set a node's TLS host | UI → High Availability → *TLS host*, or `"TlsHost": "www.example.com"` on the same endpoint (omitted = unchanged), see [Networks that block UDP](#networks-that-block-udp) |
| Give a node more addresses | A node with a second interface: UI → High Availability → pen icon next to the *Public IP*, or `"ExtraIps": ["198.51.100.7"]` on the same endpoint (omitted = unchanged, `[]` = none). Managed clients try them in order when the public IP does not answer, before they move to another node, and keep them out of the tunnel. Plain clients, exits, the mesh and the probes use the public IP only. Older clients ignore them. |
| Decommission a node | **Drain**, wait until its clients moved, then **Remove** (only a draining node can be removed). The API takes `{"Draining": true}` on the same endpoint. |
| Route clients through an exit | UI → Routing, see [Exit nodes and routing policy](routing-policy.md). Exits run InnoAccess for Linux; their egress IP is the source address of their poll. |
| Upgrade | One party at a time: orchestrator first, then the nodes. Never restart all parties at once. |
| Full cluster restart | Standard Galera procedure: start the member with the most recent state first, with `safe_to_bootstrap: 1` in `grastate.dat` |

### Upgrading to transports

The node compose file publishes more ports (`51801-51809/udp`, `443/tcp`). Taking it over recreates `net`: the node's
tunnels drop for a moment, so do one node at a time, at a quiet hour. Port 443 must be free on the host, or `net` does
not start; remove the line if something else uses it. Upgrade the orchestrator first, as always.

### Upgrading to all nodes active

The DNS failover is gone. Upgrade the orchestrator first, then the nodes one at a time:

1. **Orchestrator.** From now on nobody updates the VPN record: it keeps pointing at the node that was active last,
   and existing configs keep working through that node. Make it a plain static record at your DNS provider (you
   can delete the reg.ru API access), and create one static record per node. The `ha.dns.regru.*`,
   `priority`, `fail_threshold`, `min_failover_interval`, `auto_failover` and `on_promote` keys are ignored;
   remove them from your config and `.env`. The orchestrator deletes the exit check's `ha-probe-exit` peer.
2. **The nodes.** Until a node is upgraded it still writes statistics only if it was the active one; upgraded
   nodes write the peers located on them. Statistics settle once all nodes run the new version.
3. Set every node's endpoint on the *High Availability* page, and hand out configs with the per-node records to
   spread new clients. To move the old record to another node, change it at your DNS provider; clients follow
   within its TTL.

### Upgrading to exits over `wgx`

Exits connect to every node through `wgx<slot>` and run InnoAccess for Linux instead of wg-quick. Upgrade in this order:

1. **Orchestrator.** It gives every exit candidate a slot and makes the candidate carrying the old `0.0.0.0/0`
   marker the default exit. The marker stays while any node still runs the old version.
2. **InnoAccess on each exit host**, alongside its old wg-quick `wg0` (see
   [Setting up an exit host](routing-policy.md#setting-up-an-exit-host)). Replies of `wg0` flows have connection
   mark 0 and keep using the main table route into `wg0`.
3. **The nodes, one at a time.** Each reports its version with the heartbeat. Once every node reports one, the
   orchestrator strips the old marker.
4. **Remove wg-quick from the exits** (`systemctl disable --now wg-quick@wg0`).

A standalone server strips the marker at once. Changing the PostUp masquerade rule is not needed: `WGP-NAT`
exempts traffic into `wgx` (and `wgm`) from it.

### Mesh

With more than one node the overlay table, rule 5100 and the `WGP-FWD`/`WGP-NAT` chains of the
[routing policy](routing-policy.md) are applied even without exits and lists, so clients on different nodes reach
each other through `wgm<j>`. Nodes that joined before the mesh create their `mesh.key` on the next start. Until a
node has published its key, the others have no `wgm` link to it and route its clients by the subnet route.

A link changes to the [AmneziaWG disguise](#how-it-works) by itself within seconds of the second of its nodes being
updated, and back if one of them is rolled back. Traffic between clients on these two nodes pauses for about 10 s
then, and for the moment wg-portal restarts, because the translator runs inside it. The disguise costs CPU time and
throughput (in our lab about 300 instead of 1500 Mbit/s). This concerns only traffic between clients on different
nodes; internet traffic does not use the mesh.

### Replacing the orchestrator

1. On any node, export the CA from its database copy:
   `docker compose -f docker-compose.ha-node.yml run --rm wg-portal -ha-export-ca /app/data/ca-export`.
2. On the new orchestrator host, copy `ca.pem` and `ca-key.pem` into `./data/ha/` and write the node IPs into
   `./data/ha/members` (one per line), so it joins the existing cluster instead of creating a new one.
3. Start the orchestrator compose with the same `.env`. Point `portal.example.com` at the new host.

## Configuration reference (`ha` section)

| Key | Default | Description |
|-----|---------|-------------|
| `role` | `standalone` | `standalone`, `orchestrator` or `node` |
| `node_id` | hostname | Unique name of this party |
| `public_ip` | | Galera address; for nodes also the address users and probes connect to (required on the orchestrator) |
| `data_dir` | `data/ha` | CA, certificates, `galera.cnf`, generated node config |
| `heartbeat_interval` | `10s` | Node heartbeat |
| `heartbeat_timeout` | `60s` | A node with an older heartbeat does not write the statistics of peers located nowhere |
| `reconcile_interval` | `30s` | How often nodes apply database changes to the kernel (`docker-compose.ha-node.yml` sets `5s`, so a managed client's exit change applies within seconds) |
| `probe_interval` / `probe_timeout` | `30s` / `15s` | Health probes (information for the UI and managed clients) |
| `probe_url` | `<web.external_url><web.base_path>/api/v1/client/ip` | Returns the caller IP as plain text |
| `coordinator_ips` | `public_ip` | Orchestrator addresses pinned in managed client configs (list) |
| `orchestrator_url`, `join_token` | | Node only, used by `-ha-init` |
| `galera.cluster_name`, `galera.sst_user`, `galera.sst_password` | `wg-portal`, `mariabackup`, | Orchestrator; handed to nodes on join |

All keys can be set with environment variables named `WG_PORTAL_HA_<KEY>`, for example
`WG_PORTAL_HA_PROBE_INTERVAL`. The keys of the removed DNS failover (`priority`, `fail_threshold`,
`min_failover_interval`, `auto_failover`, `on_promote`, `dns.regru.*`) are ignored.
