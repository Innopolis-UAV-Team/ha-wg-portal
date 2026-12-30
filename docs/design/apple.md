# InnoAccess for iPhone and Mac

Status: trial, started 2026-12-29. The Go half is in `pkg/wgpclient/apple`, the app in
[InnoAccess-apple](https://github.com/Innopolis-UAV-Team/InnoAccess-apple). It has not run on a real device yet. Keep this file
updated when the implementation diverges. It builds on `docs/design/jumpers.md` (the managed client), `docs/design/transports.md`
and `docs/design/client-routing.md`; `docs/design/android.md` is the closest relative.

## Why
About a third of the team has an iPhone, and some have Macs. They can only use the stock WireGuard app: one node, no
failover, no exits, no way around blocked WireGuard.

## Decisions
Confirmed 2026-12-29:

| Question | Decision | Consequence |
|----------|----------|-------------|
| One app or two? | One project with a graphical app for each system | No separate terminal client for the Mac |
| How is it signed? | By hand, on a Mac of the team | No App Store, see "Installing" |
| Where do the Go tests run? | On GitHub's Macs, in the public wg-portal repo | `.github/workflows/apple.yml` |
| Repository | `Innopolis-UAV-Team/InnoAccess-apple`, public | GitHub's Macs cost nothing there |

Chosen during the work:

| Question | Choice | Why |
|----------|--------|-----|
| Base | A fork of `amnezia-vpn/amneziawg-apple` (MIT) | Kept up to date; WireGuard's own app has had no commit since February 2023 |
| What goes out of it | Xray | No Swift code used it, and iOS limits the memory |
| What stays | Its AmneziaWG library, for configs without the `# wgp-` lines | The core brings the same library anyway |

## How it works
```
app (Swift)  <-- messages -->  VPN extension
                                 Swift                                   Go
                                 PacketTunnelProvider: settings   <-->   apple.Session: wgpclient.Run, wireguard-go, processors
```

- **The core is `pkg/wgpclient`.** `apple.Session` is its `Tunnel`: a wireguard-go device on the extension's interface.
- **Only the extension can configure the interface.** Swift waits in `Next`, passes the `Settings` to
  `setTunnelNetworkSettings` and answers with `Give`, as on Android. Unlike there the interface stays when its routes change.
  Another node, address or transport needs no new settings.
- **What the extension sends bypasses its own tunnel.** Good for the connections to the nodes and the coordinator. But:
  - *The health check* must go through the tunnel. `Session.Ping` puts its pings straight into WireGuard and takes the answers
    out again (`ping.go`, `wgpclient.PingTunnel`).
  - *The DNS forwarder* of direct websites cannot ask the VPN's DNS servers. So only addresses can be direct for now.
  - *The speed test* runs in the app, whose traffic does go through the tunnel. The extension only reports the result, if the
    user shares the statistics.
- **Routes:** a full tunnel is a default route with exceptions (the nodes, the coordinator, the local networks, direct
  addresses), so that the system treats the VPN as the main connection.
- **The app asks the extension** with messages (`ManagedMessage`): what the tunnel does now, and to choose a node or an exit.
  Only while it is connected: there is no extension to ask before. Transport and statistics are lines of the config, so they
  can be changed at any time; a running tunnel restarts with them.
- **Importing a plain config** (file or QR code) asks for the portal's address and makes the config managed; empty: it stays
  plain. The app asks the portal for its key itself, because our library is only in the extension. HTTPS only: iOS refuses more.
- **No deadline for the first answer:** the base ends an iPhone tunnel that has no WireGuard answer within 12 s. Not a managed
  one: failover takes longer.
- **No network:** Swift reports it (`NetworkChanged`), and the health check pauses.
- **Transport:** `auto` unless the config says otherwise, as on Windows and Android.

### Mac
- Outside the App Store the extension must be a *system extension*
  ([TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)). The base has an
  *app extension*, which works for development builds on registered Macs only. The change belongs to the first release:
  - the app installs the extension, and the user approves it once in the System Settings;
  - it runs as root and cannot read the user's keychain, where the base keeps the configs.
- macOS 13 or later (Go 1.27).

### iPhone
- The extension may use about 50 MB, by reports of developers; Apple documents no number. Above it, iOS ends the VPN.
- The library must be built on a Mac.

## Installing
Only an organization may offer a VPN in the App Store
([guideline 5.4](https://developer.apple.com/app-store/review/guidelines/)), and TestFlight follows the same rules. So neither.

- **iPhone:** "ad hoc". Every phone's identifier is registered with the account, at most
  [100 iPhones per year](https://developer.apple.com/help/account/devices/devices-overview). A new phone needs a new build, and
  the app must be signed again about once a year.
- **Mac:** signed with Developer ID and notarized. Sign first, then make the checksums and `latest.sig`: signing changes the
  files.

## Phases
1. **Go half:** done. Test: two nodes and a coordinator in one process, on a real `utun` interface.
2. **App, development build:**
   - The fork with our library runs a managed config: written, built on GitHub without signing.
   - Node in use, pickers for node, exit and transport, statistics and speed test: written.
   - v0.1.1, tagged 2026-12-30: a pre-release on GitHub with both apps, **unsigned**, made by `build.yml`. It is a state to
     sign and try, not one to install; the Mac app still has the app extension.
   - Trial on one Mac and one iPhone: not started.
3. **Release:** system extension, updates, the managed lines in the portal's QR code.

## To find out on real devices
- Memory on an iPhone, over each transport.
- Whether new network settings interrupt open connections.
- Whether the processors' sockets survive Wi-Fi to mobile data. If not, a node change repairs it after 15 to 20 s.
- Battery, as on Android.
- IPv6: a full tunnel without an IPv6 address lets IPv6 leave beside it, as on Windows and Linux. Android blocks it. Phones
  often have IPv6 on mobile data.
