# InnoAccess for Android

Status: trial, started 2026-12-29. Keep this file updated when the implementation diverges. It builds on
`docs/design/jumpers.md` (the managed client), `docs/design/transports.md` and `docs/design/client-routing.md`.

## Why
Phones can only use the stock WireGuard app: one node, no failover, no exits, no way around blocked WireGuard. Wanted is
the managed client that Windows and Linux have.

## Decisions
Confirmed 2026-12-28 and 2026-12-29:

| Question | Decision | Consequence |
|----------|----------|-------------|
| Base | A fork of `wireguard-android` (Apache-2.0) with our Go core inside, as on Windows | Tunnel list, QR and file import, tile, always-on, app exclusion and log viewer exist already |
| Repository | `Innopolis-UAV-Team/InnoAccess-android`, private, on top of upstream's history | Upstream's fixes can be merged |
| Direct rules in the first version | Apps, and since 2026-12-29 IP addresses and networks | Websites need the relay, later |
| Who picks the excluded apps | The user | An excluded app also gets around every blackhole, see "Excluded apps" |
| Who installs it | Fewer than 50 phones | Google's free limited account is enough |

## How it works
```
app process
  Kotlin/Java                              Go (libwg-go.so)
  GoBackend: VpnService, networks   <-->   managed.go: wgpclient.Run, wireguard-go, awg and tls processors
```

- **The core is `pkg/wgpclient`, unchanged in its logic.** Its `Tunnel` is a wireguard-go device in the app's process
  (`tunnel/tools/libwg-go/managed.go`). WireGuard sends to the processors on `127.0.0.1`, as on the other platforms.
- **Only Android can create the VPN interface.** Its routes and MTU are fixed when it is created. Go asks for a new one
  only when those change (the first start, another network, no usable exit); another node, address or transport is just a
  new peer on the same interface.
- **No network** (no entry from `ConnectivityManager`): the health check pauses.
- **Go never calls into Java.** A Java thread waits in `wgManagedNext`, creates the interface and hands its descriptor
  over with `wgManagedGive`. Calls from Go threads into the JVM have
  [traps](https://github.com/amnezia-tun0-fix/strict-split-tunneling-notes) that this avoids.
- **The app's own connections** (coordinator, nodes, processors) stay outside the tunnel, because the core cuts their
  addresses out of the routes. No `VpnService.protect` is needed. The app itself must be inside the VPN: it checks the
  nodes with pings through it.
- **The phone's networks** come from `ConnectivityManager`: apps may not list interfaces.
- **IPv6:** a full tunnel without an IPv6 address blocks IPv6. On Windows and Linux it leaves beside the tunnel.
- **Managed lines:** upstream's config class drops comments; ours keeps the `# wgp-` lines, also through the editor.
- **State** is next to the config: `<name>.state.json`, `.state.transport`, `.state.direct`.
- **The tunnel's screen** has a row each for transport, preferred node, exit, applications and excluded addresses. Node and
  exit are set at the coordinator, also while disconnected, and apply without a restart; the others are saved in the config, which restarts
  the tunnel. For a managed config the editor no longer offers the applications.
- **Statistics and speed test** (`telemetry.md`): a switch, off by default, that shows the disclaimer before it goes on, and
  "Test speed" while connected. The switch is the `# wgp-stats` line, so it also restarts the tunnel.
- **Importing a plain config**, from a file or a QR code (the portal's has no managed lines), asks for the coordinator's
  address and makes the config managed (`wgpclient.ManageText`). An empty address keeps it plain.
- **Excluded addresses** are the other clients' `# wgp-direct` lines, and follow the same rules: never the VPN's own networks
  or a blackhole. Go cuts them out of the routes (`ApplyDirect`), so a change makes a new interface. The coordinator's
  `direct` lists apply too, but only their addresses, not their names. If Android refuses the routes of a long list, the
  tunnel goes on without it.
- **Transport:** `auto` unless the config says otherwise, as on Windows.

### Differences from upstream
- Android 10 (API 29) and later: `getConnectionOwnerUid`, needed below, is new in it. 64-bit only.
- No root backend: it knows no managed configs. Updates come from our server, see "Releases".
- A stopped VPN service gives up its tunnel at once. Android destroys it later, and upstream's `onDestroy` then stops the
  tunnel that was started in the meantime (after a changed config or another transport).
- Go 1.27.5 with upstream's `CLOCK_BOOTTIME` patch: without it Go's timers stand still while the phone sleeps.

### Changes in the core
- `*_linux.go` is not built for Android, which Go counts as Linux: exit mode and its cleanup call iptables and netlink.
- Pings are unprivileged: apps get no raw sockets.

## Excluded apps
An excluded app, with all its processes, uses the phone's normal connection. Its server sees the user's own address. But
the app can still find out that a VPN is running:

| It checks | Result |
|-----------|--------|
| Its public address | the user's own |
| Whether its own network is a VPN | no |
| All networks of the phone (`getAllNetworks`) | **a VPN is there** |
| The interfaces (`tun0`) | **a VPN is there** |
| The installed apps | possibly InnoAccess, by name |

We cannot hide these; Android provides them.

- **Blackholes:** an excluded app reaches blackholed addresses, over the user's own connection. Accepted 2026-12-29. The
  coordinator's `direct` lists have no apps, so the admin has no say in it.
- **It cannot use the tunnel on purpose.** Android lets any app bind a socket to `tun0`, and so learn the exit's public
  address. The app drops such packets, see "The filter".
- **The relay is no substitute:** a relayed app keeps the VPN as its own network, so it sees more, not less.

### The filter
`appfilter` in InnoAccess-android wraps the interface from which wireguard-go reads. It asks Android who owns each new flow
(`getConnectionOwnerUid`), which names an owner only for apps inside our VPN. Everything else is dropped. The idea and most
traps come from [amneziawg-go#199](https://github.com/amnezia-vpn/amneziawg-go/pull/199) and its
[notes](https://github.com/amnezia-tun0-fix/strict-split-tunneling-notes).

- **When:** apps are excluded or included, or the phone has another profile (work profile), which the VPN does not cover.
- **TCP:** each connection is judged when it opens. Later packets pass: a socket the app has closed has no owner any more.
- **UDP:** a flow in use is judged again every 2 s, as another app may get its port.
- **While Android answers** (milliseconds), only that flow's packets wait, so an app that floods `tun0` slows nobody down.
- **Ping** has no owner, so with the filter on it only goes to private addresses. The core pings its node there.

What it costs while it is on, also for apps inside the VPN:
- no ping to public addresses, no protocols besides TCP, UDP and that ping;
- no TCP for an app that itself binds to `tun0` (Android does not find the owner). Ordinary apps do not;
- a UDP packet is lost if its socket is closed right after sending;
- with "only these apps" and a Private DNS host name set in Android, names probably do not resolve, as in AmneziaVPN: the
  system's own resolver is outside the VPN then. Not tested. Android's default, "Automatic", works.

Plain WireGuard configs (not managed) have no filter.

## Battery
The core pings its node every 5 s and polls every 30 s, and WireGuard sends a keepalive every 25 s. While the phone sleeps
the CPU stands still and so do these, but how long it still sleeps is unknown. The trial measures it: the app logs a
`SLEEP` line at least 10 minutes apart with the share of time the CPU was awake. If it is bad, the core gets a slow mode
for a phone with its screen off.

## Installing
- An APK from our server. Google plans to ask for a registered developer on certified phones worldwide in 2027
  ([FAQ](https://developer.android.com/developer-verification/guides/faq)); the date for Russia is open.
- The free [limited account](https://developer.android.com/developer-verification/guides/limited-distribution) covers 50
  devices without an ID check, but is meant for hobbyists and learners. Otherwise: an organization account (D-U-N-S
  number), or the "advanced flow" on each phone (24 h wait, once).
- The application id `ru.innospector.innoaccess` and the signing key are final since v0.9.0: a change means a reinstall. The
  trial builds are another app, `ru.innospector.innoaccess.debug`, with a throwaway key.

## Releases
As for the other clients: a tag `vX.Y.Z` builds, signs and uploads to MinIO, `wgp-client/innoaccess/android/`:
`innoaccess-X.Y.Z.apk`, the same file as `innoaccess-latest.apk` for links, and `latest.sig`, the signify-signed list of
SHA-256 sums (the key of the Windows and Linux clients).

- **Updater:** upstream's, with our address and key. The app looks at its start and about every 45 minutes, and offers the
  update in the tunnel list. Android itself refuses an APK with another signing key. Debug builds never look.
- **Pipeline:** two containers on our own runner. One compiles, with Gradle plugins and other people's code; only the other
  one gets the signing keys, and it runs nothing but the signing and the upload.

## Phases
1. **Trial** (now): one managed config on a real phone, with a status line and pickers for transport, exit and exclusions.
   - node failover, `awg`, `tls`, `auto`;
   - Wi-Fi to mobile data and back: do open connections survive the new interface?
   - a night of battery use;
   - an excluded app, checked with a detector app.
2. **First release** (v0.9.0): node picker, signed updates, CI. Before more people get it: the filter for excluded apps (built and tested
   2026-12-29), the managed lines in the portal's QR code (it strips them today; since
   v0.9.2 the app asks for the coordinator instead), the final icon.
3. **Later:** direct websites through the relay, 32-bit phones if anybody has one.

## Trial results
### Emulator with Android 17 against the lab, 2026-12-29
| Check | Result |
|-------|--------|
| First connection, traffic through the exit | works, 6 s |
| Node stops answering | the other one after 14 s, on the same interface; 21 to 30 s over `awg` |
| `auto`, WireGuard's port blocked | `awg` after 51 s |
| `auto`, all UDP blocked, `awg` remembered | `tls` after 26 to 29 s |
| Transport picker, quick off and on | works, after the fix in "Differences from upstream" |
| New VPN interface with an open connection | the connection survives, no data lost |
| Node failover, open connection on which the phone also sends | survives |
| Node failover, open connection on which only the server sends | hung; goes on after the fix of the nodes, see below |
| Excluded app | leaves with its own address |
| Preferred node changed | the other node after 3 to 8 s, the exit stays |
| Exit changed to another one, to none and back | applies in 2 to 4 s; also when chosen while disconnected |
| Excluded address | leaves with the phone's own address, the rest through the exit |
| Excluded app looks for the VPN | sees `tun` |
| Excluded app binds to `tun0`, v0.9.0 | **gets out through the exit** with TCP, UDP and ping |
| The same with the filter | no TCP, UDP or public ping; private addresses inside the VPN still answer its pings |
| "Only these apps", with the filter | the listed app uses the exit, also DNS and connections from outside; the others are blocked |
| Excluded app floods `tun0`, 3000 flows/s | other apps still connect in 4 ms, none of 60 fail |
| VPN switched off and on during a flood | no crash |
| Statistics off: poll, speed test | the coordinator gets no figures |
| Statistics on: poll, speed test | the regular figures, and the speed test once with the rate the app showed |

`tls` was tested with the lab's CA mounted into the emulator's CA directory.

Downloads in Chrome and Brave go through the exit and the app counts them; IPv6 is unreachable while the VPN is on.

Wi-Fi off, mobile data after 3 s: the app makes two new VPN interfaces and a download in Chrome goes on over the same
connection. After 12 s without any network it hung, for two reasons, both fixed on 2026-12-29:

- **The app changed the node for nothing**, after three failed pings. The core now does not count pings while the phone has
  no network (`OfflineTunnel`, only Android implements it).
- **The nodes dropped the download after a node change**, for clients on every platform. The exit goes on answering over the
  old node until the client sends something on that connection, and the old node's `rp_filter` dropped it on the way to the
  mesh, because `wgx<slot>` had no address (see `jumpers.md`, "Mesh"). It needs a rollout to the nodes.

With both, the download goes on 15 to 20 s after mobile data is up, and about 30 s after a change from a dead node: TCP
tries again later and later.

### Phone
- Excluded apps: work.
- Downloads in Brave go through the tunnel and are counted.
- Wi-Fi off during a download: Brave waits ("pending") until Wi-Fi is back, also without the VPN. Chrome in the emulator does
  the same: once the connection breaks, a download started on Wi-Fi is not resumed on mobile data.
- Not done yet: battery, an open connection from Wi-Fi to mobile data in an app without that rule, always-on, a detector app.
