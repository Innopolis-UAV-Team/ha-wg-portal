# Transports: getting past DPI and blocking

Status: implemented; designed 2026-12-17, revised after review rounds 1 and 2 (AmneziaWG facts checked against
`amneziawg-go`). Where it says `wgp-client`, the client is now InnoAccess (the core `pkg/wgpclient`). Phases 1 to 4 (`awg`, `tls` and `auto`) are implemented; `auto` is the default in InnoAccess for Windows. It builds on `docs/design/jumpers.md` (jumpers, the poll, the location loop) and changes none of
its routing. Keep this file updated when the implementation diverges.

## Why
- Plain WireGuard is easy to fingerprint: fixed message types (1–4) and fixed handshake sizes (148 and 92 bytes).
  DPI in the regions we serve already blocks or throttles it, and UDP as a whole is blocked on some networks.
- Different networks call for different disguises, so the user picks a **strategy** in the client and the server
  understands all of them at once.

## Scope
1. **AmneziaWG (`awg`)**, UDP: WireGuard with junk packets, padding and masked message headers. Implemented here.
2. **WebSocket over TLS (`tls`)**, TCP 443: for networks that block UDP. Implemented here.
3. Future work: QUIC-like transports (Hysteria-style, MASQUE CONNECT-UDP).
4. Future work: fronting through a CDN.

`plain` (WireGuard as today) stays the default and keeps working for every existing config.

**HA nodes only.** A standalone server runs with host networking, where 443 usually belongs to the UI's reverse proxy,
and has no location loop to resolve the real client IPs. Standalone support is future work.

## Model: a transport is a port, not a client property
```
client wgp0 ──► local processor 127.0.0.1:x ══ disguised ══► jumper: listener ──► processor ──► wg0
```
- **Each strategy is its own listener on every jumper**: its own port (and on 443, its own URL path). A packet's
  strategy is decided by where it arrives. A **processor** behind the listener removes the disguise and hands the
  plain WireGuard datagram to `wg0` on localhost.
- **Processors never decrypt WireGuard.** They have no private keys; WireGuard authenticates the peer by its key as
  always. So `wg0` keeps one peer per client, and the location loop, the overlay, the exit rules and the mesh stay
  exactly as they are. All transports enter `wg0`: no new client interface on the jumpers.
- **Not by source IP:port.** Behind NAT, the public IP:port identifies one flow only while the NAT keeps the
  mapping: it changes on timeouts, mobile handovers and Wi-Fi/LTE switches, and carrier-grade NAT puts many clients
  on one IP. Routing by arrival port needs no client identity at all.
- **One local address per client flow.** A processor opens its own UDP socket to `wg0` for every client flow (a TLS
  connection, or an AmneziaWG source address), bound to its **own IP in `127.0.0.0/8`** (all of it is loopback on
  Linux; no configuration needed). Addresses come from `127.64.0.0/10`, handed out in sequence from a random start
  and never reused while the node runs (4 million of them): a reused address would make the registry report a new
  client's IP for an old peer whose stale `wg0` endpoint still points there. `127.0.0.0/24` stays clear (Docker's DNS
  is on `127.0.0.11`). `wg0` sees each client at a distinct address, its replies come back to the socket
  of the right client, and WireGuard's roaming follows a client whose flow is replaced.
  - Why distinct IPs and not just ports: under handshake load the kernel rate-limits handshakes **per source IP**
    (20/s, burst 5, `drivers/net/wireguard/ratelimiter.c`). On one `127.0.0.1` every transported client would share
    one bucket, and anyone with the jumper's public key (it is in every downloaded config) could flood `wg0` and cut
    off exactly the clients in censored regions.
  - The processors also rate-limit handshake initiations **per real source IP** themselves (same 20/s, burst 5),
    because only they see real IPs.
- **The processors run inside the node process** (`internal/app/transport`), not in separate containers: the location
  loop reads their sessions in-process (below), and there is nothing new to deploy.
  - Consequence: WireGuard tunnels survive a restart or upgrade of the node container (the `net` service keeps the
    interfaces), transported ones do not. A restart drops every TLS connection and the AmneziaWG flow table, and
    empties the session registry. Clients recover by themselves: a closed TLS connection is redialled to the same
    jumper at once, without counting as a failed ping; an AmneziaWG flow is rebuilt by the client's next handshake
    initiation, about 15 s after its data goes unanswered, so the client may fail over to another jumper first.
    Accepted: upgrades are rare and both outcomes are fine.

### Client IPs stay visible
Behind a processor, `wg0` sees a loopback address instead of the client. The client's real address is a diagnostic
instrument we keep:
- The processors keep a **session registry**: local address (`127.x.y.z:port`) → `{Transport, Remote (client
  IP:port), Since}`.
- The location loop already reads every `wg0` peer's endpoint for `HaPeerSession`. An endpoint in `127.0.0.0/8` is
  looked up in the registry, and the real address goes into the existing `HaPeerSession.Endpoint`; a new `Transport`
  column holds the strategy (`plain` for everything else). Without a registry entry (just after a restart) the raw
  loopback address is stored. The UI shows both on the peer and the HA pages, so an admin sees who connects how, from
  where.
- `PeerStatus.Endpoint` and the statistics use the same lookup. They are written by the jumper the peer is located on,
  which is the jumper whose registry holds the session.
- `wg show` on a jumper shows the loopback address for such peers; the node logs one line per new processor session
  (`transport session tls 1.2.3.4:5678 -> 127.64.0.17:40001`) for debugging from the shell.
- Rejected: transparent proxying (sending to `wg0` from the client's real IP with `IP_TRANSPARENT`, steering the
  replies back with conntrack marks and a policy rule). It keeps the real IP inside the kernel too, but if the
  processor dies, `wg0` answers in plain WireGuard straight to the client, and a plain UDP flow from the same
  IP:port as a TLS connection would collide in conntrack.

## Ports and deployment
Adding a published port to the node compose recreates `net` and tears every tunnel down (`jumpers.md`, "Ports and
deployment"). So **phase 1 reserves all ports at once**, before any transport exists:
- `51801-51809/udp`: UDP transports. Each server interface with `awg` gets its own port from this range (unique
  across interfaces; the first one 51801), and its translator forwards to `127.0.0.1:<that interface's listen
  port>`. For `tls` the path selects the interface, so all interfaces share 443.
- `443/tcp`: the TLS transport. Fixed, not configurable: ACME `tls-alpn-01` only works on public port 443, and
  changing a published port recreates `net`. Jumpers do not serve the client API or the UI, so 443 is free.
- The UDP range is separate from the mesh (51701–51763) and exits (51901–51963).
- The reservation itself recreates `net` once, which tears every tunnel down for a moment: the upgrade notes of
  phase 1 say so, and admins do it in a quiet hour.

## Strategy 1: AmneziaWG (`awg`)
### Wire format (checked against `amneziawg-go`, 2026-12-16)
AmneziaWG changes only the outside of WireGuard messages, for one **profile** shared by both ends:
- `Jc`, `Jmin`, `Jmax`: before each handshake initiation, the client sends `Jc` junk datagrams of random length.
- `I1`–`I5` (since AWG 1.5): "signature" packets that imitate another protocol (described in a small language),
  sent before the handshake. Like the junk, the receiver ignores them.
- `S1`–`S4` (`S3`, `S4` since v2): random bytes prepended to the initiation, the response, the cookie reply and the
  data messages.
- `H1`–`H4`: the 32-bit message type values instead of 1–4 (v2: a range, a random value per packet).
- **Header protection (v3):** after the MACs are computed over the message, the message is XORed with ChaCha20 keyed
  by the profile's `HeaderProtectionKey`, the nonce being the first 12 bytes of the `S` padding (so `S` ≥ 12). For
  data messages only the 16-byte header is masked. (`device/send.go`: `AddMacs`, then `XORKeyStream`.)

### Profile: header protection with standard types
The supported profile is **v3 header protection with `H1`–`H4` = 1–4**, as the Amnezia docs recommend with header
protection:
- `Jc`, `Jmin`, `Jmax`; `S1`–`S4`, each ≥ 12; `HeaderProtectionKey`; `H1`–`H4` = 1, 2, 3, 4. The `H` lines may be
  left out: `amneziawg-go` defaults them to 1–4.
- Unmasked and stripped of its padding, every message is then **byte-for-byte stock WireGuard**. The MACs are
  computed over the plain message, so nothing has to be re-signed, cookies pass through untouched, and no key but the
  profile's is involved.
- The mesh between jumpers uses the same translation with a derived profile: `jumpers.md`, "Mesh".
- It is also what works today: Amnezia made v3 "in response to widespread blocking in Russia in June and July 2026";
  an older profile may already be detected there.
- Rejected options: `H` values other than 1–4, `RandomTrailers`, `ContentPaddingAddition`, timer options, and for now
  `I1`–`I5` on the managed client (see below). The jumper simply drops incoming `I` packets, so stock apps that send
  them still connect.
- Rejected: a v2 profile (changed `H` values, no protection). It forces the translator to recompute `mac1` in all four
  directions, to find the client's public key by trial-verifying `mac1` over every peer, and to translate cookies.
  Revisit only if the stock apps we need lack v3 (see "Open questions").

### Processor: a translator, both sides
The same Go package (`internal/awg`) runs on the jumper (in front of `wg0`) and in `wgp-client` (in front of the
client's tunnel), so the client keeps a stock WireGuard tunnel on every platform (WireGuardNT on Windows, the kernel on
Linux, wireguard-go on Android) and needs no AmneziaWG driver.
- **The mask** (`amneziawg-go`: `noise-protocol.go`, `receive.go`): IETF ChaCha20
  (`chacha20.NewUnauthenticatedCipher(key, packet[0:12])`, counter 0), the 32-byte key being the profile's
  `HeaderProtectionKey` (base64 in `.conf` files; hex over the UAPI). The nonce is the first 12 bytes of the packet,
  i.e. of the padding. Keystream byte 0 lines up with the **type field, at offset `S_t`** (the padding of message type
  `t`), not with the start of the packet. For handshake messages the keystream covers the whole message from there;
  for data messages only its 16-byte header.
- **Inbound (AmneziaWG → WireGuard):** compute keystream bytes 0–3 once, then try the four message types: the size
  must be exactly `S1+148`, `S2+92`, `S3+64`, or at least `S4+32` for data, and the 4 bytes at `S_t` must unmask to
  `t`. Unmask the rest, strip the padding, forward. Anything else (junk, `I` packets, garbage) is dropped.
- **The jumper verifies `mac1` before forwarding an initiation** (keyed with the jumper's public key, as `wg0`
  would): a datagram that only happens to unmask to type 1 must not cost `wg0` a Curve25519 operation or count as
  handshake load, and it is the gate that creates flows. The client needs no such check: its stock tunnel checks
  `mac1` first, and its socket only talks to its jumper.
- **Outbound (WireGuard → AmneziaWG):** prepend random `S` padding, mask with its first 12 bytes as the nonce. The
  client translator sends the `Jc` junk datagrams before every initiation its tunnel emits.
- **Sockets:** the client translator answers its tunnel from the same socket it listens on (the tunnel's endpoint),
  or the endpoint pinning in `client.go` sees a roam and resets.
- **Flow table on the jumper:**
  - a flow (real source IP:port → own `127.x.y.z` socket to `wg0`) is created **only by a verified initiation**; data
    from an unknown source is dropped, and a NAT rebinding recovers through WireGuard's own re-handshake;
  - caps on flows per real IP (generous: carrier-grade NAT) and in total; a full table gives up a flow that `wg0` has
    not answered, so a flood by someone who knows the profile displaces itself, not the clients;
  - a flow expires after 3 minutes without packets, or 10 s if `wg0` never answered it.
- **Amplification:** the only answer `wg0` gives to an unauthenticated initiation is the cookie reply, so the profile
  must keep `64+S3 ≤ 148+S1`. Responses only follow authenticated initiations.
- **Interop is tested against `amneziawg-go`** (a test-only dependency): handshakes and data in both
  directions, client and server. Cookie replies are covered by our own round-trip test only.
- **`I1`–`I5` on the managed client:** not in the first version (they need the signature-packet language). Add them
  if junk plus header protection is detected in the field.

### Server side
- One profile per HA interface, edited in the UI as `Name = Value` lines. Validation: the supported options only,
  `S` ≥ 12, `H1`–`H4` = 1–4 (or absent), `Jmin` ≤ `Jmax`, the amplification rule, and the MTU rule below.
- Changing the profile (a new key, new sizes) disconnects plain AmneziaWG clients until they download their config
  again; managed clients pick it up at their next poll. The UI says so before saving. (The upstream
  `domain.AmneziaWGOptions` validation on the `amneziawg` branch only parses numbers; it is a starting point, not
  enough.)
- Every jumper runs one translator per such interface, on the interface's `awg` port.
- **Plain clients get it too**, if their app supports v3 header protection: the config download offers an
  AmneziaWG variant: endpoint `<jumper>:51801` and the profile lines in `[Interface]`. It is the zero-code Android
  path through the stock AmneziaWG app.
- shortcut: every data packet of an `awg` client crosses the translator in user space on the jumper. Measured on a lab
  jumper (2 vCPU, one client, 4 TCP streams, 2026-12-17): about 530 Mbit/s each way over `awg` against 3.1 Gbit/s plain,
  with one reader goroutine per listener. If that limits throughput, first add readers; then move the jumper side to a native AmneziaWG interface (the kernel module, as on the
  upstream branch). Clients do not notice: the wire format is the same. That costs the kernel module on every jumper
  and a second client interface in the routing (`iif awg0` rules, `/32 dev awg0` overlay routes), which is why it is
  not the first step.

### MTU
`S4` is added to every data packet **in both directions**, also to what `wg0` sends, which only knows its own MTU. One
MTU therefore serves all transports. The validation requires

`max(Interface.Mtu, PeerDefMtu, every per-peer MTU of the interface) + S4 ≤ 1420`

(1420 leaves room for the IPv6 and UDP headers and WireGuard's 32 bytes on a 1500 path). With `S4` ≥ 12 this means
**`awg` needs an MTU of at most 1408**; the UI error says so. Example: MTU 1380 allows `S4` up to 40. Lowering the MTU
to enable `awg` applies to every client of the interface, and Windows clients reinstall their tunnel once (a short
blip). No per-transport MTU, and no tunnel reinstall when the strategy changes.

## Strategy 2: WebSocket over TLS (`tls`)
### Server side
- The node process listens on 443 with TLS 1.2 and 1.3, like any web server. It offers only `http/1.1` in ALPN, because WebSocket needs an
  HTTP/1.1 upgrade. A browser negotiates the same with a server without HTTP/2.
- **Certificate:** each jumper needs a DNS name (`HaNode.TlsHost`), and gets a public certificate for it through
  ACME `tls-alpn-01` on 443 (`golang.org/x/crypto/acme/autocert`), or from files the admin provides.
  - The certificate cache lives in `data/ha/acme` (`autocert.DirCache`), so re-creating the container does not run into
    Let's Encrypt's duplicate-certificate limit. The admin's files are `data/ha/tls/{cert,key}.pem`.
  - `NextProtos` is `http/1.1` plus `acme.ALPNProto`.
  - `GetCertificate` is wrapped so that every ClientHello asks for `TlsHost`: a probe by IP (no SNI) or with another name
    gets that certificate, as from an ordinary web server, instead of a failed handshake, and autocert never requests a
    certificate for a name a prober sends.
  - The HA guide warns: the name travels in clear text in the SNI, so no "vpn" in it, and every name with a public
    certificate is published in Certificate Transparency logs, where censors can list them. Admins who want to avoid
    that use files from another source.
- **Path secret:** one random path per HA interface (`/<26 random characters>`), sent to managed clients in the poll
  and in their config download. Never in the unauthenticated `/client/key` answer.
  Only `GET <path>` with a WebSocket upgrade reaches the processor. Anything else gets the **decoy**: a built-in
  static site with cat photos (`internal/app/transport/www`), or the admin's own in `data/ha/www`. The built-in one is
  public, so a censor can look for it: the guide recommends an own site. An active prober sees an ordinary web site. No reverse proxy to a
  real site: that would make the jumper fetch from the internet whenever a prober asks.
- **Framing:** one WireGuard datagram per binary WebSocket message, at most 16 KB (more than any MTU needs).
- **Per connection:** after the upgrade, one UDP socket to `wg0` from its own `127.x.y.z`; that address goes into the
  session registry with the connection's remote address.
- **Limits:** sockets are created only for a WebSocket on the secret path; a cap on connections per source IP and in
  total; an idle timeout of 3 minutes, as for `awg`; the per-real-IP handshake rate limit (see "Model"), shared with `awg`.
- The session registry gets the client's address with the first packet `wg0` sends it, other than a cookie: only a peer
  gets one, also when its session goes on over a new connection without a handshake.
- `github.com/gorilla/websocket` is already a dependency.

### Client side
- `wgp-client` listens on `127.0.0.1:<random>` (the tunnel's endpoint) and opens `wss://<TlsHost><path>`, dialling
  the jumper's IP directly on 443, with the SNI set to `TlsHost`. It answers its tunnel from the same socket.
- The certificate is checked against the system's roots. shortcut: no pinning; a state-installed root can therefore
  see that this is a WebSocket tunnel, but not inside WireGuard. Pin the SPKI through the signed poll if that matters.
- **TLS fingerprint:** Go's `crypto/tls` ClientHello is easy to recognise (JA3/JA4). The client uses
  `github.com/refraction-networking/utls` to send the ClientHello Chrome 159 sends for a WebSocket (captured 2026-12-17):
  the uTLS profile of Chrome 133 with only `http/1.1` in ALPN and no ALPS, plus the ML-DSA signature algorithms and the
  `trust_anchors` extension Chrome added since (`internal/tlsws/hello.go`). It has to follow Chrome from time to time.
- A lost connection is dialled again after 2 s, to the same jumper; the WireGuard session goes on.

### Known limits
- **TCP inside TCP:** WireGuard carries the user's TCP, and the outer TCP retransmits too. On lossy links throughput
  drops sharply. It is the fallback for networks that block UDP, not the default. Measured in the lab without loss
  (2026-12-17, 4 TCP streams, client to client through two jumpers): 470 Mbit/s down, 270 up, against 410 and 360 over
  `awg` and 1260 and 940 plain.
- **TLS-in-TLS fingerprinting:** the user's own HTTPS handshakes keep their sizes and timing inside WireGuard inside
  TLS, and some DPI looks for exactly that. Padding and batching the frames against it is future work.
- **MTU:** TCP removes the path MTU limit for the inner datagrams, so `tls` keeps the interface MTU.
- **The coordinator poll** still uses Go's `crypto/tls` every 30 s, which is a fingerprint of its own (future work:
  the same uTLS dialer).

## Coordinator and poll
- **HA interface settings:** a new field `domain.Interface.Transports []InterfaceTransport`, stored as JSON in one
  column (gorm `serializer:json`), in the v0 and v1 interface models (admin only):
  `[{Kind: "awg", Port: 51801, Awg: {"Jc": "4", ..., "HeaderProtectionKey": "<base64>"}}, {Kind: "tls", Port: 443,
  Path: "/<secret>"}]`. `Awg` is a `map[string]string` (the upstream `domain.AmneziaWGOptions` type, copied). An empty
  list means `plain` only, and no listeners run.
- `HaNode.TlsHost` (without one the jumper's line ends in `-`): the jumper's DNS name for the TLS transport; it defaults to the host part of `HaNode.Endpoint`
  if that is a name.
- **Poll answer** (signed, so a man-in-the-middle cannot downgrade or redirect it):
  - `Transports []clientapi.Transport{Kind string; Port int; Path string; Awg map[string]string}`, from the
    interface settings;
  - `Jumpers[].TlsHost`.
- **Bootstrap:** the poll goes directly to the coordinator. A new client on a network that blocks UDP or the
  coordinator has no cached answer, so it could never learn the transports. The **managed config download** therefore
  carries them too, beside the `# wgp-coordinator` lines (parsed in `config.go`, same `# wgp-<key> = <value>` form):
  ```
  # wgp-jumper = alfa 200.165.225.127:41489 cdn-a.example.org
  # wgp-jumper = bravo 138.16.191.39:41489 -
  # wgp-jumper-ip = 10.11.12.1
  # wgp-transport = awg 51801 Jc=4 Jmin=40 Jmax=70 S1=20 S2=24 S3=16 S4=16 HeaderProtectionKey=<base64>
  # wgp-transport = tls 443 /<secret>
  ```
  A jumper line is `<node id> <ip>:<port> <TlsHost or ->`; `wgp-jumper-ip` is their tunnel address, which the health
  pings need when the config routes nothing but `0.0.0.0/0`. A transport line is `<kind> <port>` and then `key=value`
  options (`awg`, split at the first `=`, as base64 ends in `=`) or the path (`tls`). Before the first poll, `start()`
  (`client.go`, today only `cfg.PeerEndpoint`) uses these jumpers and transports, and `excluded()` includes their IPs.
  A later poll overrides them; so does a cached answer, unless it has no transports. A config made managed with `wgp-client --coordinator` has none until its first poll.
- None of these values is a secret in the cryptographic sense: every client knows them. The path secret only keeps
  probers away, and a new one is a UI click (clients pick it up at the next poll).

## Managed client
- **Strategy setting:** per config: `plain`, `awg`, `tls` or `auto`.
  Default: `plain` in the core and on Linux; InnoAccess for Windows passes `auto` for a config without the line. A strategy the coordinator does not offer falls back to `plain` with a warning in the log.
  - It is a `# wgp-strategy = <name>` line in the config.
  - Windows (InnoAccess): set in the status pane or with `innoaccess-cli transport-set <name>`; a running tunnel switches
    at once (a new session). Its adapter has no peer until the managed loop chose the transport, and loses it when the
    transport cannot start, so no plain WireGuard packet leaves while `awg` is chosen and offered.
  - Linux: `innoaccess transport-set <name>` (as root); the service picks it up within 5 s.
- **Transport layer** (`pkg/wgpclient`): an interface beside `tunnel`:
  `dial(ctx, jumper) (local netip.AddrPort, error)` and `close()`. `plain` returns the jumper's address and does
  nothing; `awg` and `tls` start their processor and return its local address.
- **The endpoint splits in two:**
  - the **jumper address**: what the transport connects to, and what stays excluded from the allowed IPs. Today
    `excluded()` (`client.go`) excludes `c.endpoint.Addr()`; it must exclude the jumper address instead, or before the
    first poll a full-tunnel client would route its own processor into the tunnel;
  - the **tunnel endpoint**: the local processor's address, what the client pins and checks for roaming.

  A jumper switch starts the new processor first (a new local port), then re-applies the tunnel, then closes the old
  one. That keeps the guarantee of today's new session: no stale packet of the old jumper reaches the tunnel.
- **Failover:** a transport that cannot connect counts as a failed jumper ping, so the existing failover moves to
  the next jumper with the same strategy.
- **`auto`** (phase 4): tries `plain`, then `awg`, then `tls` (those the jumpers offer). It moves to the next strategy
  after a full round over all jumpers failed (the "every jumper failed" branch of `failover`, logged as
  `AUTO TRANSPORT: every jumper failed over X, trying Y`), wraps around after the last, and starts with the last
  working strategy next time: `Run` keeps it next to the cached answer (`<state file without .json>.transport`).
  shortcut: it does not move back to a lighter transport while the current one works (a laptop that left a blocking
  network stays on `tls`); probe the lighter ones now and then if that matters.
- **Other platforms:**
  - Windows: the processors run in the tunnel service of InnoAccess. WireGuardNT accepts a `127.0.0.1` endpoint (checked in the lab).
  - Android (later): the processors' sockets must be passed to `VpnService.protect()`, or they would loop into the
    tunnel.
  - Linux: a kernel WireGuard endpoint on `127.0.0.1` works (as with `udp2raw` and `wstunnel` setups).

## Open questions
- Do the stock AmneziaVPN and AmneziaWG apps on Windows and Android support v3 header protection? If not, plain
  clients cannot use `awg` until they do; managed clients are not affected.

## Phases (each verified in the lab before the next)
1. **Groundwork:**
   - the port reservation in the node compose (first, see above);
   - the session registry and endpoint lookup in the location loop, `HaPeerSession.Transport`, and the transport in the
     UI's peer details (not on the HA page, which lists no single peers);
   - the poll fields, the interface `Transports` settings (UI and API), and the transports in the managed config
     download;
   - the client's transport layer with `plain` and the endpoint split, the `excluded()` fix, the strategy setting and
     `transport-set` (Windows and Linux), and the parsing of the new config lines with their use before the first
     poll;
   - spike: a WireGuardNT endpoint on `127.0.0.1`; per-flow `127.x.y.z` source addresses inside the node container.
2. **`awg`:**
   - `internal/awg` with the interop tests against `amneziawg-go`;
   - the jumper translator on 51801, with the flow table and its limits;
   - the client translator;
   - the profile editor and its validation (options, `S` ≥ 12, amplification, MTU);
   - the AmneziaWG config download for plain clients;
   - a throughput measurement on a lab jumper.
3. **`tls`:**
   - the jumper listener with ACME, the static decoy, the path secret and the limits;
   - the client with uTLS;
   - `HaNode.TlsHost`;
   - lab test with UDP blocked on the client's uplink.
4. **`auto`** (optional): the ordered fallback.

## Future work
- **QUIC-like transport (strategy 3):** stays on UDP and looks like HTTP/3: Hysteria-style, or MASQUE CONNECT-UDP
  (RFC 9298), which also proxies datagrams without TCP inside TCP. A new listener on a free port of the UDP range.
- **Standalone servers.**
- **CDN fronting (strategy 4):** the `tls` transport through a CDN that passes WebSocket (e.g. Cloudflare). It hides
  the jumper's IP from IP blocklists. The client then talks to CDN addresses, which must be excluded from the allowed
  IPs like jumper IPs. The CDN sees the traffic metadata, and the CDN's own terms apply.
- **Native AmneziaWG interface on jumpers**, if the translator limits throughput (see above).
- **`I1`–`I5` signature packets on the managed client.**
- **An admin default strategy per client** (`ClientState.Transport` in the poll), to move a user without touching the
  device.
- **uTLS for the coordinator poll.**
- **Padding against TLS-in-TLS detection; SPKI pinning; port hopping.**

## Rationale
- **A port per strategy:** the arrival port identifies the strategy with no state, no client identity and no
  protocol guessing. Sharing one port by sniffing the protocol (like `sslh`) stays possible later, but is not needed.
- **Translators into `wg0` instead of more client interfaces:** the jumpers' routing ("one interface per link,
  routes decide", `jumpers.md`) stays as it is. A client's peer, location and exit do not depend on how its packets
  arrive.
- **One translator package for both ends:** clients keep their stock WireGuard tunnel on every platform, and the
  AmneziaWG support works on Windows and Android without an AmneziaWG driver.
- **Header protection with standard types:** the unmasked message is stock WireGuard, so the translator is padding
  plus a XOR, and it is also the AmneziaWG version made against the current blocking.
- **The node process hosts the processors:** the session registry is in memory, next to the location loop that
  needs it.

**Rejected:**
- *Routing by the client's source IP and port:* not stable behind NAT (see "Model").
- *A native AmneziaWG interface first:* it needs the kernel module on every jumper, a second client interface in the
  routing, and an AmneziaWG driver on every client platform. It is kept as the throughput upgrade.
- *nginx `stream` (or stunnel) in front of `wg0`:* one more component per jumper, no session registry, so no real
  client IPs, and no control over the TLS fingerprint.
- *Per-peer transport credentials:* WireGuard already authenticates the peer. The transport only has to keep probers
  out, which the shared path secret and the decoy do.
- *Transparent proxying to keep the real IP in the kernel:* see "Client IPs stay visible".
