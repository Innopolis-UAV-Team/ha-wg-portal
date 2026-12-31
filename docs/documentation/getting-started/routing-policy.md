WireGuard Portal can send the internet traffic of its peers through an **exit node** and route selected
destinations differently:

- **Exits.** Peers of the server interface (for example VPSs in other countries) through which client traffic
  leaves. You choose the **exit candidates** once, pick one as the **default exit**, and can assign single
  clients to another exit, or to none.
- **Bypass lists.** Destinations that leave directly through the VPN server instead of the exit.
- **Blackhole lists.** Destinations that are rejected. Blackhole always wins over bypass.

Lists contain IPs, CIDRs and domain names. Domains are matched by a built-in DNS forwarder.

The policy is applied by every wg-portal that runs WireGuard in the kernel: a standalone instance with the
`local` backend, or the nodes of an [HA cluster](high-availability.md). The HA orchestrator only stores the
settings; they replicate to the nodes with the database. A jumper (a node, or a standalone server) moves clients
off an exit it has lost by itself, see *Effective exit*. The design is in
[docs/design/jumpers.md](https://github.com/h44z/wg-portal/blob/master/docs/design/jumpers.md).

## How it works

Each exit runs InnoAccess for Linux (see below) and keeps one tunnel to every jumper. For each exit candidate, every
jumper creates its own WireGuard interface `wgx<slot>`:

- the server interface's private key and MTU, listen port `51900 + slot`;
- one peer, the exit, with allowed IPs `0.0.0.0/0` (and `::/0` with IPv6) and no endpoint: the exit connects.

The **slot** (1–63) is allocated when the candidate is added and never changes. The exit peer also stays a normal
peer of `wg0`, so nothing changes for peer management.

An interface with at least one candidate is in **exit mode**: wg-portal does not install a default route wg-quick
style (that would send the server's own traffic, database replication and SSH replies through the exit), and a
peer that is not a candidate cannot be saved with `0.0.0.0/0` or `::/0` in its extra allowed IPs. On a standalone
server, interfaces without candidates behave as before; HA nodes never install that route.

**Detected default routes.** A peer that carries `0.0.0.0/0` or `::/0` but is not a candidate (typically
configured before exit nodes existed) is listed as *detected* on the routing page and in `Detected` of
`GET /routing/exits`. Use *Add as candidate* and save to adopt it.

A packet from a peer (`iif wg0`) passes:

```
filter FORWARD    -> chain WGP-FWD:  anti-spoofing of the wgx interfaces, then
                                     dst in wgp-block{4,6} or wgp-block-dns{4,6} -> REJECT,
                                     then ACCEPT -i wg0 -o wgx+, -i wgx+ -o wg0, -i wg0 -o wgm+, -i wgm+ -o wg0
mangle PREROUTING -> chain WGP-MARK: dst in wgp-bypass{4,6} or wgp-bypass-dns{4,6} -> MARK 0x10000000
ip rules:
  pref 5100                                        lookup 0x57000000 (overlay: VPN-internal traffic)
  pref 5200  iif wg0 fwmark 0x10000000/0x10000000 lookup main     (bypass)
  pref 5210  iif wg0 from <HA probe peer>          lookup main     (HA health probe skips the exits)
  pref 5215  iif wg0 from <client>                 lookup <exit>   (a client with its own exit, or main for "none")
  pref 5220  iif wg0                               lookup <exit>   (everyone else: the effective default exit)
table 0x57000000 (overlay)  = <interface subnets> dev wg0, <networks behind peers> dev wg0,
                              <exit tunnel IP>/32 dev wgx<slot>,
                              HA: <address>/32 and networks of a peer located on node j dev wgm<j>
table 0x57000001            = unreachable default (fail closed)
table <exit> = 0x57000000 + ifindex of wgx<slot>: default dev wgx<slot>
nat POSTROUTING   -> chain WGP-NAT:  -o wgx+ ACCEPT, -o wgm+ ACCEPT (traffic into exits and the mesh is
                                     never masqueraded)
mangle FORWARD    -> chain WGP-MSS:  TCP MSS clamped to the path MTU on wg+
```

Traffic between peers, to networks behind peers (their extra allowed IPs, except default routes and except
exit peers) and to exit tunnel IPs is decided at 5100 and never reaches an exit. An exit can only send
from its own tunnel IP: other VPN source addresses from `wgx<slot>` are dropped.

**Effective exit.** Each jumper decides from its own kernel which exits are **usable**: the handshake on
`wgx<slot>` is younger than 180 s. A client's traffic leaves through

1. its assigned exit, if usable;
2. else the default exit, if usable;
3. else the usable exit with the fewest assigned clients;
4. else nowhere: it is rejected (fail closed), so it never leaves silently from the jumper's own address.

A client assigned `none` leaves through the jumper directly. Without any candidate there are no 5215/5220 rules,
as before. Rule 5215 exists only for clients whose own exit leads elsewhere than rule 5220.

Rejected TCP connections get a reset, everything else an ICMP *administratively prohibited*, so clients fail
fast instead of timing out. Traffic to the server itself (for example its DNS forwarder) is never rejected.

**HA mesh.** On an HA cluster with more than one node, a peer located on another node j (see *Client location* in
[High availability](high-availability.md)) gets overlay routes `dev wgm<j>` for its addresses and networks, which
replace the `dev wg0` routes of its networks. The overlay, rule 5100, `wgm` and the FORWARD/NAT/MSS chains then
apply even without candidates and lists. Client isolation needs a second
rule for clients on other nodes, because `WGP-FWD` accepts the mesh first: see *Client isolation* in
[High availability](high-availability.md).

**Realms.** The *Realms* page (admins) divides a server interface into isolated subnets. The chain `WGP-ACL`, which comes
first in `WGP-FWD`, rejects new connections between a realm and every other VPN network, including the networks behind
peers of other realms, on the same node and across the mesh. Peers of one realm reach each other, and every realm
reaches the internet, the server itself and the tunnel addresses of the exits.

- Peers belong to the realm whose subnet contains their address. All others are in the main realm, the interface's
  default peer networks. To put existing peers into a realm, create it with their subnet: their configs stay valid.
- New peers of a user get an address of the realm the user is assigned to. If you change the address of an existing
  peer, its device must download the config again.
- Users who may not create peers themselves (`core.self_provisioning_allowed` is off) request them in their profile, with
  a realm and a purpose. Admins decide on the *Requests* page and can change the realm. The peer is created on approval.
- A full realm gets the next free subnet. Clients with a split tunnel only reach it after they download their config again.
- Connections that are open when you create a realm stay open.
- Realms are IPv4 only, and refused on interfaces with IPv6 addresses.
- On an HA cluster, update every node first. The page lists the nodes that do not enforce realms yet.

When there are no candidates, no enabled lists, no realms and no other HA node, wg-portal removes all chains, sets, rules,
exit and mesh interfaces and routes.

## Setting up an exit host

An exit is an Ubuntu host, or a container, running InnoAccess for Linux (`innoaccess`) in exit mode: the tunnel of a
peer that is an exit candidate runs as an exit when the coordinator says so. One exit per host or container.

1. **Create a peer** for it in the UI, owned by no user or by an admin, with keys generated by wg-portal. Peers
   owned by other users and peers without a stored private key are refused as candidates, and only admins can
   download an exit's config.
2. **Add it as a candidate** on the *Routing* page (below). This allocates its slot.
3. **Install InnoAccess** on the exit host: copy the binary to `/usr/local/bin/innoaccess`, then, as root,
   `innoaccess install --config <downloaded config>` (it has the `# wgp-coordinator` lines). `innoaccess status`
   shows its links to the nodes.
   **Or in Docker**, from the InnoAccess image: `deploy/ha/clients/docker-compose.exit.yml`, one directory per exit,
   with the config as `wgp.conf` and `EXIT_IP` (the host address its traffic leaves from) in `.env`. Each exit gets
   its own network, so several exits can share a host, each leaving from its own address.
   **Moving from `wgp-client`**: natively, `systemctl disable --now wgp-client` first; in Docker, take over the new
   compose file and run `docker compose -f docker-compose.exit.yml up -d --remove-orphans` (newer wg-portal images
   no longer contain `wgp-client`).

InnoAccess polls the coordinator every 30 s and caches the last answer in `/var/lib/innoaccess/<tunnel>.json`, so it
starts without the coordinator too. As an exit, it creates `wgpj<n>` per jumper (the tunnel address as `/32`,
endpoint `<jumper IP>:51900+slot`, allowed IPs = the VPN subnets, keepalive 25 s), masquerades the VPN subnets out of every
non-tunnel interface (`-s <subnet> ! -o wgpj+`), and sends replies back to the jumper the client's latest packet came through (connection mark `n`,
`ip rule fwmark n/0xff lookup 0x5750+n`). Its rules live in the chains `WGPC-PRE`, `WGPC-OUT`, `WGPC-MSS`,
`WGPC-FWD` and `WGPC-NAT`; it removes everything when it stops. The exit's poll also reports its **egress IP** (the
poll's source address) and its liveness, shown on the routing page.

!!! tip
    On the VPN server, restrict its own masquerade rule to the uplink
    (`-t nat -A POSTROUTING -s 10.11.12.0/24 -o eth0 -j MASQUERADE`). `WGP-NAT` keeps exit traffic un-NATed
    anyway.

## Choosing the exit

In the UI, open **Routing** (admin menu):

1. Under *Exit nodes*, add the exit peers of the interface as **candidates** and save. The table shows each one's
   slot, reported egress IP and last poll. Candidates that fail the admission checks (added before they existed)
   are flagged.
2. Select the **default exit**, or **None**. Removing the default exit from the candidates clears it.
3. Under *Clients*, assign a client its own exit: *default*, *none* or an exit. Managed clients
   (`innoaccess exit-set`) set it themselves.

Changes apply within the jumpers' `ha.reconcile_interval` (at once on a standalone server). Each selection writes
an audit entry.

Traffic from the clients to private networks behind the server (for example its LAN) also goes to the exit. Add
such networks to a bypass list.

## Lists

Lists are uploaded on the *Routing* page, one file per list, or pasted. Each list is a **bypass**, a
**blackhole** or a **direct** list and can be disabled without deleting it. Lists apply to all server interfaces.

A **direct** list is for sites that refuse the addresses of servers: InnoAccess sends this traffic out from the
user's own address, beside the VPN. Users can add their own entries and ignore these lists. Other clients, and nodes,
ignore them. **Update every node before you save the first direct list:** older ones treat it as a bypass list.

Format, one entry per line:

```
# comments start with "#"
192.0.2.10              # an IP
198.51.100.0/24         # a CIDR
example.com             # a domain: matches example.com and all its subdomains
*.example.net           # a leading "*." or "." is accepted
0.0.0.0 ads.example.org # hosts file lines (0.0.0.0, 127.0.0.1, ::, ::1) take the domain names
```

Public blocklists in hosts file format can be uploaded as-is: hosts lines of other addresses (such as
`255.255.255.255 broadcasthost`) and names without a dot (such as `localhost`) are ignored. If any line is
invalid, the whole list is rejected, and the first 10 errors are shown with their line numbers.
`0.0.0.0/0` and `::/0` are not allowed in lists.

**Blackhole wins.** An address in both kinds is rejected. A domain in a blackhole list is never bypassed or direct,
even if another list, or a user's own rule, contains it or one of its parents.

## Domain rules: the DNS forwarder

Domains work through the built-in DNS forwarder:

1. Enable it under *DNS forwarder* and enter one or more **upstreams** (`host[:port]` or a DNS over HTTPS URL
   such as `https://dns.example/dns-query`, tried in order with a 2 second timeout each). An upstream that fails
   is tried last for the next 10 seconds, so an unreachable one does not delay every lookup; the switch is logged
   as a warning.
2. Set the interface's **peer DNS** to the server's tunnel address, for example `10.11.12.1`, and hand out new
   client configs (or *Apply peer defaults*).

The forwarder listens on UDP and TCP port 53 of every server interface address. When the question name, or any
name in the CNAME chain of the answer, matches a list domain, the answer's A/AAAA records are added to the
`wgp-bypass-dns` or `wgp-block-dns` set. Entries expire with the record TTL, at least 10 minutes and at most
one day; a later answer never shortens it. When a domain is removed from a list (or its list is disabled), the learned addresses of that kind are
flushed; clients that still cache an answer are routed normally until they query again.

Limits:

- Clients that use DNS over HTTPS or a hardcoded DNS server bypass domain rules (IP and CIDR rules still apply).
- A blackholed domain does not resolve (an empty answer), and connections to its learned addresses are rejected. InnoAccess
  does not know these addresses: a user who enters one by hand as a direct rule gets through. Blackhole the network too
  where that matters.

### Pi-hole as upstream

A Pi-hole (or any other filtering resolver) can serve as upstream when it is a peer of the VPN:

1. Create a peer for the Pi-hole host and connect it like any client, for example as `10.11.12.53`.
2. Let the Pi-hole answer queries from the tunnel (in Pi-hole: *Settings → DNS → Permit all origins*, or
   listen on the WireGuard interface).
3. Set the forwarder upstream to `10.11.12.53`.

The server's own queries reach the Pi-hole through the tunnel route; they never use the exit. Caveats:

- The Pi-hole sees all queries as coming from the VPN server, not from the individual clients. Turn off its rate
  limit (*Settings → DNS → Rate-limiting*, `0`): its default of 1000 queries a minute per client then counts the
  whole VPN as one client.
- **HA:** the Pi-hole connects to one node; the other nodes reach it through the mesh (IPv4). Run InnoAccess
  on its host so it moves to another node when its node fails, or use the coordinator's Pi-hole below.

### HA: one Pi-hole on the coordinator

The nodes' forwarders reach a Pi-hole next to the orchestrator over DNS over HTTPS, through the portal's own URL and
reverse proxy. The coordinator only answers callers with the public IP of a registered node, so it is no open
resolver (behind a reverse proxy, `web.trusted_proxies` must be set, as for the client API).

1. In the orchestrator's `.env`: `COMPOSE_PROFILES=pihole`, `DOH_UPSTREAM=pihole:53` and optionally
   `PIHOLE_UPSTREAMS` (default `1.1.1.1;1.0.0.1`), then `docker compose up -d`. The Pi-hole has no published DNS
   port and its rate limit is off (every query comes from the coordinator). Its web UI listens on
   `127.0.0.1:8053` (`PIHOLE_UI_BIND`).
2. Set the forwarder upstreams to `<external URL>/api/v1/client/dns-query` and a public resolver as fallback.
3. To take over an existing Pi-hole, export it under *Settings → Teleporter* and import it under the same menu
   in the new one. The import skips `/etc/dnsmasq.d`: copy those files to `pihole/dnsmasq.d/` and restart the
   Pi-hole.

Every lookup a client makes takes a round trip from its node to the coordinator. While the coordinator or its
Pi-hole is down, the nodes use the fallback: names only the Pi-hole knows (local DNS records) do not resolve and
nothing is filtered until it is back.

## Troubleshooting

On the VPN server (or HA node):

```
ip rule                                  # prefs 5100, 5200, 5210, 5215, 5220
ip route show table $((0x57000000))      # overlay
ip route show table $((0x57000000 + $(cat /sys/class/net/wgx1/ifindex)))
wg show wgx1                             # the exit's handshake decides whether it is usable
wg show wgm2                             # HA: the mesh link to the node with mesh index 2 (endpoint 127.0.0.1: disguised)
ipset list -t                            # wgp-block4, wgp-block-dns4, wgp-bypass4, ... and their sizes
iptables -S WGP-FWD
iptables -t mangle -S WGP-MARK           # and the ip6tables equivalents
iptables -t nat -S WGP-NAT; iptables -t mangle -S WGP-MSS
```

With `advanced.log_level: debug`, wg-portal logs every applied command, rule and route; failed commands are
logged with their output.

Requirements and notes:

- The `iptables` binaries of the container and the host must use the same backend (both nft, the default on
  current distributions), and the kernel needs `ip_set`, `xt_set` and `xt_MARK`, which Debian and Ubuntu
  kernels ship.
- Our chains are jumped from position 1 of `FORWARD`, `PREROUTING` and (with exits or the HA mesh) nat
  `POSTROUTING` and mangle `FORWARD`. wg-portal moves the jumps back to the top when a `PostUp` hook inserts rules before them.
- Exit table numbers are `0x57000000 + interface index` of `wgx<slot>`, far above wg-portal's own tables
  (`advanced.route_table_offset + interface index`). A collision is reported as an error. `0x57000000` and
  `0x57000001` are the overlay and the unreachable table.
- Exits need the UDP ports `51900 + slot` on the jumpers; HA node compose files publish `51901-51963`. On a
  standalone server, open them in its firewall. A slot whose port equals an interface listen port is skipped.
- Very large lists are limited by the database's `max_allowed_packet` (16 MB by default on MariaDB).
