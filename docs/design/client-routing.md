# Client routing: apps and websites that leave from the user's own address

Status: phases 1 and 2 (server, core, Windows, Linux) are written and lab-tested 2026-12-28, not released. It builds on
`docs/design/jumpers.md` (the managed client, the lists, the DNS forwarder). Keep this file updated when the
implementation diverges.

## Why
Some sites refuse addresses of hosting providers. All our addresses are such: the exits, and the nodes that `bypass`
lists leave from. The only address these sites accept is the user's own, so the decision must be made on the user's
machine, before the traffic enters the tunnel.

## Goals and non-goals
- A **direct** rule names a website, a network or an app. Its traffic leaves through the device's normal connection.
  Everything else is routed as today.
- One rule model and one core for Windows and Linux now, Android, macOS and iOS later.
- Managed clients (InnoAccess) only. A plain WireGuard config cannot do this.
- Not a security boundary: a user can always disconnect the VPN.
- Not in this design: a different exit per site or app, "only these apps use the VPN", rules on exits.

## Decisions
Confirmed 2026-12-28:

| Question | Decision | Consequence |
|----------|----------|-------------|
| Who sets the rules? | Admins, with a list kind `direct` next to `bypass` and `blackhole`; users add their own on the device, and can turn the admin's list off there (on by default) | See the next row |
| Can a user's rule get around a `blackhole` list? | No, neither with entries nor with apps | The client gets the blackholed networks and keeps them in the tunnel; blackholed names stop resolving for everybody |
| Which DNS answers for direct sites? | The VPN's, as for all names | The user's provider sees no lookups and the DNS lock stays. A site may answer with a server near our node instead of near the user |
| Windows without the policy API (10, and probably 11 before 24H2) | Websites only | App rules there would need a signed kernel driver |

## Rules
| Rule | Matches | Set by |
|------|---------|--------|
| Domain | The name and its subdomains, as in the lists | Admin, user |
| IP or CIDR | The destination | Admin, user |
| App | Windows: path of an exe. Linux: started through our command. Android: package name. macOS: signing identifier | User |

- Admin lists have no apps: paths differ per machine.
- **A `blackhole` always wins**, see below. An admin's `direct` wins over `bypass`.
- **Never direct:** the VPN's own networks (`PollResponse.Subnets`, the config's allowed networks), its DNS servers, the
  tunnel address and `0.0.0.0/0`. This also applies to a domain that resolves to such an address (internal names on the
  Pi-hole), and to direct apps.
- A user who turned the admin's list off has only their own rules; the blackholes still apply.
- Rules matter only while the client is a full tunnel (`client.fullTunnel`). In a split tunnel that traffic is direct
  already.

### Blackholes
The node drops blackholed traffic, but direct traffic never reaches it. So:
- **Names:** the node's DNS forwarder answers a blackholed name without any address (it used to give the
  address, and connections were rejected). It still learns the addresses, for clients that resolve elsewhere. This is new
  for every client, also plain WireGuard ones. Not NXDOMAIN: Windows then waits 12 s for the DNS servers of its other
  network cards, which the DNS lock silences (lab).
- **Networks:** the client gets the blackholed networks with the direct rules. It cuts them out of the direct networks
  and learned addresses, and keeps them in the tunnel for direct apps (`Direct.Keep`), where the node drops them.
- **Fail closed:** without the coordinator's rules (first start, an old coordinator) nothing is direct.

What is left: the client does not know the *addresses* of blackholed *names*. A user who enters such an address by hand,
or a direct app that looks names up with its own DNS over HTTPS, gets through. Accepted 2026-12-28, rather than
forbidding users' networks and apps; where it matters, blackhole the network too.

## Server
- `RoutingListKind` gets `direct`, in `SaveList`, the REST API and the *Routing* page.
- **Nodes must ignore `direct` lists.** An older one takes every unknown kind for `bypass` and would send
  these sites out from its own address. Update all nodes before the first `direct` list is saved.
- **Its own endpoint.** The client polls every 30 s, so the rules do not go into the poll. `PollResponse.DirectRules` is
  their hash, `""` only from an old coordinator. When it changes, the client fetches `GET /api/v1/client/direct`, signed
  like the poll: the direct domains (without blackholed ones) and networks, and the blackholed networks. It caches them
  next to its state file. An answer may have 16 MiB.
- Old clients ignore the field.

## Core (`pkg/wgpclient`)
1. **Shared code.** `pkg/routelist`: the list parser, the domain matcher and the DNS forwarder, used by the nodes and the
   clients.
2. **DNS forwarder.** With at least one domain rule, the client runs a forwarder on its tunnel address, port 53, and the
   system uses it as its DNS server. Its upstreams are the config's `DNS` servers. For a matching answer it first makes
   the A and AAAA addresses direct, **then** returns the answer, so the first connection is right already. HTTPS records
   (type 65) of a direct domain come back empty: they carry addresses of their own, and browsers fall back to A and AAAA.
   AAAA records come back empty too if the host has no IPv6 of its own: the address would go to the exit. The forwarder
   answers this host only, as its address is open to the whole VPN.
   Without domain rules nothing changes: DNS goes to the config's servers. Except on Windows, where the forwarder always
   runs and turns NXDOMAIN into an empty answer (`Hooks.NoNXDomain`): Windows asks the DNS servers of all network cards,
   and after NXDOMAIN it waits 12 s for those the DNS lock blocks. An empty answer is final at once. An NRPT rule would
   work too, but it stays in the registry after a crash, and the computer then resolves nothing.
3. **`DirectTunnel`** (`direct.go`) is what a platform implements: `ApplyDirect(Direct)` with the direct prefixes (static
   and learned), the apps, what direct apps must keep in the tunnel, and the DNS server to set; and `FlushDns`.

**Not through AllowedIPs.** Nodes and the coordinator are cut out of the allowed IPs (`excluded`, `subtract`), which is
fine for a handful. Each address splits `0.0.0.0/0` further, measured with random addresses:

| Direct addresses | Tunnel routes | Time to compute |
|---:|---:|---:|
| 10 | 282 | 0.5 ms |
| 100 | 2,411 | 10 ms |
| 500 | 11,021 | 0.2 s |
| 2,000 | 39,879 | 4 s |
| 10,000 | 176,087 | 90 s |

**Learned addresses** expire with the record's TTL, but stay at least 10 minutes: programs reuse an address after its
record expired, and must not reach the site from the exit then. When a rule is removed, the learned addresses go at once,
and the system's DNS cache is flushed after every change of the domains: a cached answer never passes the forwarder.

**Open connections must keep their path** when an address becomes direct or expires. A connection that changes its path
keeps its old source address and dies. Windows decides once per connection (lab). On Linux this needs care, see below.

## Platforms

### Windows
`FwpmConnectionPolicyAdd0` (user mode, `fwpuclnt.dll`) adds a policy "connections that match these conditions leave through
this interface" (`tunnel/direct.go`, `tunnel/firewall/direct.go` in InnoAccess). No driver and no routes.

- **One policy per address range.** Windows has no "keep in the tunnel" policy, so a direct app gets policies for the
  gaps between the `Direct.Keep` networks.
- It works only with the TCP/IP option *Route Policies*, off by default and per IP version. The service turns it on
  (`netsh ... routepolicies=enabled store=active`) when there are rules, and off again if it was off before. The file
  `route-policies` remembers that, so it also happens after a crash.
- The policies live in the WFP session of the DNS lock (`tunnel/firewall`): they vanish with the service, also after a
  crash. Adding them, and `netsh`, still works after `elevate.DropAllPrivileges`.
- A policy names one interface. When the default route moves (Wi-Fi to Ethernet), all policies are replaced. Without a
  default route there are none.
- An app's lookups go through Windows' DNS client, so they stay in the VPN.
- A helper program with another exe needs a rule of its own.
- Where the function is missing, app rules report a problem and address rules become host routes through the default
  gateway. Then open connections do change their path.

### Linux
`pkg/wgpclient/direct_linux.go`; its head comment lists the tables and rules.

- **Addresses:** while something is direct, the tunnel's routes are in a table of their own, with `ip rule`s (32700 to
  32707) before `main`. A direct address is a `throw` route there, so the lookup goes on to `main` and follows the host's
  own routes. No gateway to track. While nothing is direct, the routes are in `main` as before.
- **A domain in an admin list switches every full tunnel to these rules.** Hooks then find no internet routes in `main`.
- **Open connections:** routes apply per packet, so without care an open connection dies whenever its address becomes
  direct or expires. Not only when a list changes: an address expires with its DNS record, while a download may still
  run. So packets with the tunnel's source address use a second table without `throw` routes, and packets with another
  source address use `main`. Only new connections, which have no source address yet, follow the current rules. Forwarded
  packets (containers, VMs) always follow them, so their open connections do break.
- **Apps:** `sudo innoaccess direct <command>` starts a program, as the calling user, in the cgroup `<interface>.direct`.
  iptables marks its packets, `ip rule`s route the mark, and it is masqueraded, as a socket may already have the tunnel's
  address. Rules by path are not possible: Linux has no routing by executable. Not in the container, which cannot create
  the cgroup.
- **DNS:** `resolvectl` gets the forwarder's address, in the container `/etc/resolv.conf`.

### Android, macOS, iOS
Not tested; from the vendors' documentation. They come with their clients.

| | Apps | Fixed networks | Websites |
|---|---|---|---|
| Android | `addDisallowedApplication` | `excludeRoute` (Android 13 and later) | Relay |
| macOS | Probably `NETransparentProxyProvider`: it can leave a flow to the system. Whether it sees the source app must be tried | `excludedRoutes` | Relay or routes |
| iOS | **Not possible**: per-app VPN needs a managed device | `excludedRoutes` | Relay |

- **The relay:** on Android, apps and routes are fixed until the app establishes a new VPN interface, which is too much
  for every learned address. But there WireGuard runs inside our process and sees each packet first. Packets to a direct
  address go to a userspace TCP/IP stack instead of WireGuard, and the app opens the connection itself, outside the
  tunnel (Android: `VpnService.protect`). `tunprobe` already uses that stack (`wireguard/tun/netstack`).
- iOS limits the memory of a tunnel extension; developers report about 50 MB, some less. The relay and a large list must
  fit.

**Why not the relay everywhere?** It would give one mechanism for all platforms, but it needs every packet in our
process. Windows and Linux use WireGuard in the kernel and would lose its speed.

## User interface
- **Windows:** *Direct* in the tunnel view: the admin's entries (read-only) with a switch to ignore them, and the user's own websites and apps.
  `innoaccess-cli direct-list`, `direct-add`, `direct-remove`, `direct-admin-set <on|off>`.
- **Linux:** the same four as `innoaccess` commands, and `innoaccess direct <command>`.
- The user's rules are `# wgp-direct = <domain or CIDR>` and `# wgp-direct-app = <exe>` lines in the config, like the transport, so they survive an
  export and apply without a restart. `# wgp-direct-list = off` ignores the admin's list.
- The status shows how many addresses are direct now, and why app rules are unavailable.

## Limits
- **Shared addresses.** Sites behind the same CDN address as a direct site go direct too, while it is learned.
- **DNS that passes us by.** A browser with its own DNS over HTTPS hides its lookups, so domain rules do not see them.
  The server's lists have the same limit.
- **Other domains of a site.** A page that loads its login or videos from another domain needs that domain in the list.
- **Visibility.** The user's provider sees direct connections, and the site sees the user's address. That is the point,
  but the UI should say so when a rule is added.
- **IPv6.** A client without a VPN IPv6 address sends IPv6 directly today, whatever the rules say.

## Lab results (2026-12-28)
### Windows
client-win, Windows 11 25H2 (26200), WireGuard for Windows with the tunnel `lab`. `1.1.1.1/32` was routed into the tunnel,
where it does not answer; `a.exe` and `b.exe` are copies of one test program.

| Case | `a.exe` | `b.exe` |
|------|---------|---------|
| No policy | tunnel | tunnel |
| Policy for `a.exe`, *Route Policies* off | tunnel | tunnel |
| Policy for `a.exe`, *Route Policies* on | **direct** | tunnel |
| The same, `b.exe` started by `a.exe` | | tunnel |
| Session closed | tunnel | tunnel |
| Policy for the address `1.1.1.1` | **direct** | **direct** |

"Direct" means TCP, connected UDP and unconnected UDP all got their answers; TCP and connected UDP showed the uplink's
source address. A connection opened under a policy kept working after the policy was removed.

That the API needs 24H2 is the claim of another project
([nf-switcher](https://github.com/Nasseralenezd/nf-switcher)); Microsoft's page names no version.

With the InnoAccess service itself: policies and *Route Policies* can be set after the privilege drop, the DNS lock holds,
5,006 policies take 0.5 s and one more 2 ms.

### Linux
Network namespaces on kernel 5.10, two plain links in place of the uplink and the tunnel, one open TCP connection:

| While the connection is open | Without the source rules | With them |
|------|---------|---------|
| Its address becomes direct | dies | **survives** |
| Its direct address expires | dies | **survives** |

### The whole feature
`test/ha-vagrant/direct.ps1`, client-linux3 and client-win against the redeployed coordinator, nodes and exits. On both:
- an admin's site, its subdomain (first connection after the first lookup) and network leave from the client, the rest
  from the exit;
- the user's own site; the admins' list off and on again; removed rules stop at once;
- a blackholed network and name stay blocked against the user's site, network, a bigger network around it and a direct
  program;
- open downloads on either path survive rule changes; a direct one also a node failover and an exit switch;
- the forwarder answers the client, not another peer;
- after a restart with the coordinator down (Linux: after `kill -9`) the cached rules apply; without them (Linux) nothing is
  direct;
- after a disconnect no rule, route, iptables chain, cgroup or *Route Policies* option is left.

Windows, a name that does not exist (`Hooks.NoNXDomain`): Edge gives up after 0.9 s instead of 12.0 s. Also checked: short names
with a search domain, a split tunnel, port 53 taken by another program (the config's servers are used until it is free),
the service killed (nothing is left).

Not tested: IPv6 over a real tunnel, Windows before 24H2, Store apps, desktop programs on Linux, hybrid cgroups.

## Phases
1. **Websites and networks**, Windows and Linux: done.
2. **Apps**, Windows and Linux: done.
3. **Android, macOS, iOS** with their clients: the relay, and the app rules of Android and macOS.

Rollout: every node before the first `direct` list is saved, then the clients.

## Sources
- Windows: [FwpmConnectionPolicyAdd0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmconnectionpolicyadd0),
  [its settings](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_network_connection_policy_setting0)
- Linux: [Mullvad, split tunneling with Linux](https://mullvad.net/en/help/split-tunneling-with-linux-advanced)
- Android: [VPN guide](https://developer.android.com/develop/connectivity/vpn),
  [VpnService.Builder](https://developer.android.com/reference/android/net/VpnService.Builder)
- Apple: [TN3134, provider deployment](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment),
  [NETransparentProxyProvider](https://developer.apple.com/documentation/networkextension/netransparentproxyprovider),
  [excludedRoutes](https://developer.apple.com/documentation/networkextension/neipv4settings/excludedroutes),
  [memory limits (forum)](https://developer.apple.com/forums/thread/73148)
