package wgpclient

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"time"

	probing "github.com/prometheus-community/pro-bing"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

// Client mode, see docs/design/jumpers.md "Managed client": one interface wgp0 with one peer, the jumper the client
// chose. The health loop pins its endpoint, fails over between jumpers and exits, heals the interface and falls
// back to split tunnel while no exit is usable. It only pings VPN addresses (the jumper and the exits), never a
// third-party host.

const (
	healthInterval = 5 * time.Second
	pingTimeout    = 2 * time.Second
	failThreshold  = 3               // failed pings in a row before a jumper or an exit counts as failed
	failedMemory   = 5 * time.Minute // a failed jumper is not chosen again for this long, unless all jumpers failed
	healMin        = 5 * time.Second
	healMax        = 5 * time.Minute
	defaultMtu     = 1420
	keepalive      = 25 * time.Second
)

// TunnelSpec is what the tunnel interface is configured from.
type TunnelSpec struct {
	Endpoint   netip.AddrPort
	AllowedIps []netip.Prefix
	Mtu        int
}

// Tunnel is the platform part of client mode: client_linux.go or Hooks.Tunnel.
type Tunnel interface {
	// Apply creates the interface if it is missing and configures it from s. newSession drops the peer with its
	// session and moves to a new listen port: all jumpers share one key, so anything left of the old jumper's
	// session (a stale packet, its handshake to our old port) would roam the endpoint straight back.
	Apply(s TunnelSpec, newSession bool) error
	// Endpoint is the peer endpoint the kernel uses now: WireGuard roams it to wherever a valid packet came from.
	Endpoint() (netip.AddrPort, error)
	// Traffic is the peer's byte counters. They start again with a new session.
	Traffic() (rx, tx uint64, err error)
	// LocalPrefixes are the networks and main-table routes of the host's other interfaces; a default route never
	// captures them.
	LocalPrefixes() []netip.Prefix
	Remove() error
}

// OfflineTunnel is a Tunnel that knows when the host has no network at all.
type OfflineTunnel interface {
	Offline() bool
}

// PingTunnel is a Tunnel that pings through itself. For Apple: what the VPN extension sends bypasses its own tunnel.
type PingTunnel interface {
	Ping(ctx context.Context, ip netip.Addr) (rtt time.Duration, ok bool)
}

type client struct {
	cfg  *Config
	tun  Tunnel
	ping func(ctx context.Context, ip netip.Addr) (rtt time.Duration, ok bool)
	now  func() time.Time
	rng  *rand.Rand

	resp        *clientapi.PollResponse // the coordinator's answer, live or cached; nil before the first
	pickExit    bool                    // nothing was cached: pick a random exit at the first poll
	jumper      clientapi.Jumper        // NodeId "": the config's endpoint, before any answer
	addr        netip.AddrPort          // the jumper's plain WireGuard address; invalid until a jumper is chosen
	strategy    func() string           // the transport the user wants
	autoKind    string                  // the transport the auto strategy tries now; "" = from the start
	autoWorked  func(kind string)       // called when the auto strategy's transport works; nil = not remembered
	autoSaved   string                  // the kind autoWorked was last called with
	lastWant    *string                 // the strategy transport saw last; nil before the first call
	via         clientapi.Transport     // the transport in use
	proc        io.Closer               // its processor on this host, nil for plain
	endpoint    netip.AddrPort          // the tunnel's pinned endpoint: addr, or the processor; invalid without one
	jumperFails int
	downSince   time.Time            // the first failed jumper ping since one answered (or since auto moved on)
	polledAt    time.Time            // when the coordinator last answered: the host is online
	returnedAt  time.Time            // the last move back to the preferred jumper (nightReturn)
	failed      map[string]time.Time // jumper node id -> when it failed
	exitFails   map[string]int       // exit peer id -> failed pings in a row (on the current jumper)
	noExit      bool                 // no usable exit: split tunnel
	healBackoff time.Duration
	nextHeal    time.Time
	quality     quality // the figures for clientapi.Stats
	direct      *director
}

func newClient(cfg *Config, tun Tunnel, pickExit bool) *client {
	c := &client{cfg: cfg, tun: tun, ping: pingICMP, now: time.Now, rng: rand.New(rand.NewPCG(rand.Uint64(), 0)),
		pickExit: pickExit, failed: map[string]time.Time{}, exitFails: map[string]int{}, healBackoff: healMin,
		strategy: func() string { return cfg.Strategy }}
	if t, ok := tun.(PingTunnel); ok {
		c.ping = t.Ping
	}
	c.direct = newDirector(cfg, tun, func() time.Time { return c.now() })
	if len(cfg.Jumpers) > 0 { // what the config knows stands in for the first answer
		c.resp = &clientapi.PollResponse{Jumpers: cfg.Jumpers, JumperIp: cfg.JumperIp, Transports: cfg.Transports}
	}
	return c
}

func pingICMP(ctx context.Context, ip netip.Addr) (time.Duration, bool) {
	p, err := probing.NewPinger(ip.String())
	if err != nil {
		return 0, false
	}
	p.SetPrivileged(runtime.GOOS != "android") // apps there get no raw sockets, but may send pings
	p.Count, p.Timeout = 1, pingTimeout
	if err := p.RunWithContext(ctx); err != nil {
		return 0, false
	}
	s := p.Statistics()
	return s.AvgRtt, s.PacketsRecv > 0
}

// update takes a coordinator answer. It returns an exit to set with PUT /client/exit, if any.
func (c *client) update(resp *clientapi.PollResponse) (string, bool) {
	prev := c.resp
	c.resp = resp
	cur, found := c.find(c.jumper.NodeId)
	switch {
	case c.jumper.NodeId == "" || !found:
		order := jumperOrder(resp, c.rng)
		if len(order) == 0 {
			break // keep the config's endpoint
		}
		if slices.Contains(jumperEndpoints(order[0]), c.addr) {
			c.jumper = order[0] // the config's endpoint is that jumper: keep the session
		} else {
			c.use(order[0], "first coordinator answer")
		}
	case cur.Draining:
		if j, ok := c.next(func(j clientapi.Jumper) bool { return !j.Draining }); ok {
			c.use(j, cur.NodeId+" is draining")
		}
	case prev != nil && resp.PreferredJumper != prev.PreferredJumper && resp.PreferredJumper != cur.NodeId:
		if j, ok := c.find(resp.PreferredJumper); ok && !j.Draining {
			c.use(j, "preferred jumper changed")
		}
	default:
		if j, ok := c.find(resp.PreferredJumper); ok && j.NodeId != cur.NodeId && c.nightReturn(j) {
			c.use(j, "back to the preferred jumper")
			break
		}
		if !slices.Contains(jumperEndpoints(cur), c.addr) { // on an extra IP it stays there
			c.use(cur, "endpoint changed")
		}
		c.jumper = cur
	}
	c.refresh() // allowed IPs, MTU and transports may have changed

	if resp.AssignedExit != "" {
		c.pickExit = false
	} else if c.pickExit && hasDefault(c.cfg.PeerAllowedIps) { // a split config uses no exit until the user picks one
		var healthy []string
		for _, e := range resp.Exits {
			if e.Healthy && e.TunnelIp != "" {
				healthy = append(healthy, e.PeerId)
			}
		}
		if len(healthy) > 0 {
			return healthy[c.rng.IntN(len(healthy))], true
		}
	}
	return "", false
}

// tick is one round of the health loop. It returns an exit to set with PUT /client/exit, if any.
func (c *client) tick(ctx context.Context) (string, bool) {
	if !c.addr.IsValid() {
		c.start()
		if !c.addr.IsValid() {
			return "", false
		}
	}
	if t, ok := c.tun.(OfflineTunnel); ok && t.Offline() { // says nothing about the jumper: a failover would break connections
		c.jumperFails, c.downSince = 0, time.Time{}
		return "", false
	}
	if ep, err := c.tun.Endpoint(); err == nil && ep.IsValid() && c.endpoint.IsValid() && ep != c.endpoint {
		slog.Warn(fmt.Sprintf("endpoint roamed to %s, reset to %s", ep, c.endpoint))
		c.applyTunnel(true)
	} else {
		c.refresh() // recreates a deleted interface, follows changes of the host's networks and of the strategy
	}

	ip, rtt, ok := c.jumperIp(), time.Duration(0), false
	if ip.IsValid() {
		if c.endpoint.IsValid() { // a transport that cannot connect counts as a failed ping
			rtt, ok = c.ping(ctx, ip)
		}
		c.quality.ping(c.now(), c.path(), rtt, ok, c.tun)
	}
	if ip.IsValid() && !ok {
		c.jumperFails++
		if c.downSince.IsZero() {
			c.downSince = c.now()
		}
		slog.Info("jumper does not answer", "jumper", jumperName(c.jumper, c.addr), "transport", c.via.Kind, "ping", ip,
			"failures", c.jumperFails)
		if c.jumperFails >= failThreshold {
			c.failover(fmt.Sprintf("%d pings to %s failed", c.jumperFails, ip))
		}
		return "", false
	}
	c.jumperFails, c.healBackoff, c.downSince = 0, healMin, time.Time{}
	if c.strategy() == clientapi.TransportAuto && c.autoWorked != nil && c.via.Kind != c.autoSaved {
		c.autoSaved = c.via.Kind
		c.autoWorked(c.via.Kind)
	}
	return c.checkExits(ctx)
}

// start uses the config's endpoint: there is no coordinator answer, not even a cached one. If its name does not
// resolve, one of the config's jumpers will do.
func (c *client) start() {
	addr, err := net.ResolveUDPAddr("udp", c.cfg.PeerEndpoint)
	if err != nil {
		slog.Error("cannot resolve the config's endpoint", "endpoint",
			c.cfg.PeerEndpoint, "error", err)
		if order := jumperOrder(c.resp, c.rng); len(order) > 0 {
			c.use(order[0], "")
		}
		return
	}
	ap := addr.AddrPort()
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	c.jumper = clientapi.Jumper{}
	if c.resp != nil {
		for _, j := range c.resp.Jumpers {
			if slices.Contains(jumperEndpoints(j), ap) {
				c.jumper = j
			}
		}
	}
	slog.Info("using the config's endpoint", "endpoint", ap)
	c.connect(ap)
}

// transport is the one to use now: the user's strategy if the jumpers offer it, else plain WireGuard.
func (c *client) transport() clientapi.Transport {
	want := c.strategy()
	if want == clientapi.TransportAuto && c.lastWant != nil && *c.lastWant != want {
		c.autoKind = "" // the user chose auto after another one: from the start, a restart keeps the remembered one
	}
	last := want // want becomes the chosen kind below
	c.lastWant = &last
	if want == clientapi.TransportAuto {
		kinds := c.autoKinds()
		if !slices.Contains(kinds, c.autoKind) {
			c.autoKind = kinds[0]
		}
		want = c.autoKind
	}
	if c.resp != nil {
		for _, t := range c.resp.Transports {
			if t.Kind == want {
				return t
			}
		}
	}
	return clientapi.Transport{Kind: clientapi.TransportPlain}
}

// autoKinds are the transports the auto strategy tries, in its order: plain, then those the jumpers offer.
func (c *client) autoKinds() []string {
	kinds := []string{clientapi.TransportPlain}
	for _, k := range []string{clientapi.TransportAwg, clientapi.TransportTls} {
		if c.resp != nil && slices.ContainsFunc(c.resp.Transports, func(t clientapi.Transport) bool { return t.Kind == k }) {
			kinds = append(kinds, k)
		}
	}
	return kinds
}

// connect points the tunnel at the jumper address addr, through the transport, with a new session. The old processor
// closes last, so no stale packet of the old jumper reaches the tunnel.
func (c *client) connect(addr netip.AddrPort) {
	old := c.proc
	c.addr, c.jumperFails, c.via = addr, 0, c.transport()
	c.quality.left(c.now(), clientapi.SessionSwitch) // after a failover it is gone already
	if s := c.strategy(); s != "" && s != clientapi.TransportAuto && s != c.via.Kind {
		slog.Warn("the jumpers do not offer this transport, using plain WireGuard", "transport", s)
	}
	var err error
	if c.endpoint, c.proc, err = dialTransport(c.via, addr, c.jumper.TlsHost); err != nil {
		slog.Error("cannot start the transport", "transport", c.via.Kind, "jumper", addr, "error", err)
		if err := c.tun.Remove(); err != nil { // it may still run over plain WireGuard, which the user wants to hide
			slog.Error("cannot remove the tunnel", "error", err)
		}
	}
	c.applyTunnel(true)
	if old != nil {
		_ = old.Close()
	}
}

// refresh applies the current state to the tunnel; a changed strategy or transport setting reconnects.
func (c *client) refresh() {
	if c.addr.IsValid() && (!c.endpoint.IsValid() || !reflect.DeepEqual(c.via, c.transport())) {
		fails := c.jumperFails // a transport that keeps failing must still count up to a failover
		c.connect(c.addr)
		c.jumperFails = fails
		return
	}
	c.applyTunnel(false)
}

// failover moves to the current jumper's next address after failThreshold failed pings, and leaves the jumper after
// the last. When every jumper failed within failedMemory, it recreates the interface (with backoff) and starts over.
func (c *client) failover(reason string) {
	c.quality.left(c.now(), clientapi.SessionPing)
	eps := jumperEndpoints(c.jumper)
	if i := slices.Index(eps, c.addr); i >= 0 && i+1 < len(eps) {
		slog.Warn(fmt.Sprintf("FAILOVER address %s -> %s: %s", jumperName(c.jumper, c.addr), eps[i+1], reason))
		c.connect(eps[i+1])
		return
	}
	c.failed[c.jumper.NodeId] = c.now()
	if j, ok := c.next(func(clientapi.Jumper) bool { return true }); ok {
		c.use(j, reason)
		return
	}
	c.failed = map[string]time.Time{}
	// the coordinator is reached outside the tunnel: its answer since the jumpers stopped answering tells a blocked
	// transport from a host that is offline (Wi-Fi gone, sleep, captive portal), which must not move on
	if c.strategy() == clientapi.TransportAuto && c.polledAt.After(c.downSince) {
		kinds := c.autoKinds()
		next := kinds[(slices.Index(kinds, c.via.Kind)+1)%len(kinds)]
		slog.Warn(fmt.Sprintf("AUTO TRANSPORT: every jumper failed over %s, trying %s", c.via.Kind, next))
		c.quality.moved(c.via.Kind, next)
		c.autoKind, c.downSince = next, c.now() // the next one needs its own proof of being online
	} else if c.strategy() == clientapi.TransportAuto {
		slog.Warn(fmt.Sprintf("AUTO TRANSPORT: every jumper failed over %s, but the coordinator did not answer "+
			"meanwhile either: offline, keeping it", c.via.Kind))
	}
	if !c.now().Before(c.nextHeal) {
		slog.Warn("AUTO-HEAL: every jumper failed, recreating the tunnel", "retryIn", c.healBackoff)
		if err := c.tun.Remove(); err != nil {
			slog.Error("cannot remove the tunnel", "error", err)
		}
		c.nextHeal = c.now().Add(c.healBackoff)
		c.healBackoff = min(2*c.healBackoff, healMax)
	}
	if order := jumperOrder(c.resp, c.rng); len(order) > 0 {
		c.use(order[0], reason+", every jumper failed, starting over")
	} else {
		c.addr, c.endpoint = netip.AddrPort{}, netip.AddrPort{} // resolve the config's endpoint again
		c.start()
	}
}

// use switches to jumper j with a new session.
func (c *client) use(j clientapi.Jumper, reason string) {
	ep, _ := jumperEndpoint(j)
	if c.addr.IsValid() && j.NodeId != "" {
		slog.Warn(fmt.Sprintf("FAILOVER jumper %s -> %s: %s", jumperName(c.jumper, c.addr), jumperName(j, ep),
			reason))
	} else if j.NodeId != "" {
		slog.Info("using jumper " + jumperName(j, ep))
	}
	c.jumper = j
	c.connect(ep)
}

func (c *client) checkExits(ctx context.Context) (string, bool) {
	if c.resp == nil || c.resp.AssignedExit == clientapi.ExitNone {
		return "", false
	}
	var exits []clientapi.Exit
	for _, e := range c.resp.Exits {
		if _, err := netip.ParseAddr(e.TunnelIp); err == nil {
			exits = append(exits, e)
		}
	}
	ok := make([]bool, len(exits))
	var wg sync.WaitGroup
	for i, e := range exits {
		wg.Go(func() { _, ok[i] = c.ping(ctx, netip.MustParseAddr(e.TunnelIp)) })
	}
	wg.Wait()
	// only a client whose traffic goes to an exit (its own, or the interface default) splits for lack of exits
	dependsOnExit := c.fullTunnel() && (c.resp.AssignedExit != "" ||
		slices.ContainsFunc(c.resp.Exits, func(e clientapi.Exit) bool { return e.IsDefault }))
	usable := len(exits) == 0 || !dependsOnExit
	for i, e := range exits {
		if ok[i] {
			c.exitFails[e.PeerId] = 0
		} else {
			c.exitFails[e.PeerId]++
		}
		usable = usable || c.exitFails[e.PeerId] < failThreshold
	}
	if usable == c.noExit {
		c.noExit = !usable
		if c.noExit {
			slog.Warn("NO EXIT: split tunnel until an exit is back")
		} else {
			slog.Warn("exit back: full tunnel again")
		}
		c.applyTunnel(false)
	}

	assigned := c.resp.AssignedExit
	if n := c.exitFails[assigned]; assigned == "" || n < failThreshold || n%failThreshold != 0 {
		return "", false
	}
	for i := range exits { // the next answering exit after the assigned one
		e := exits[(slices.IndexFunc(exits, func(e clientapi.Exit) bool { return e.PeerId == assigned })+1+i)%len(exits)]
		if e.PeerId != assigned && e.Healthy && c.exitFails[e.PeerId] == 0 {
			slog.Warn("exit failover: " + assigned + " -> " + e.PeerId + " (" + e.Name + ")")
			return e.PeerId, true
		}
	}
	return "", false
}

func (c *client) applyTunnel(newSession bool) {
	if !c.endpoint.IsValid() {
		return
	}
	split := c.noExit || (c.resp != nil && c.resp.AssignedExit == clientapi.ExitNone)
	var vpn []netip.Prefix
	if c.resp != nil {
		for _, s := range c.resp.Subnets {
			if p, err := netip.ParsePrefix(s); err == nil {
				vpn = append(vpn, p)
			}
		}
	}
	prefixes := c.cfg.PeerAllowedIps
	if c.fullTunnel() && !hasDefault(prefixes) {
		prefixes = append(slices.Clone(prefixes), defaultRoutes(c.cfg.Addresses)...)
	}
	excluded, local := c.excluded(), c.tun.LocalPrefixes()
	s := TunnelSpec{Endpoint: c.endpoint, Mtu: c.mtu(), AllowedIps: allowedIps(prefixes, split, excluded, local, vpn)}
	if err := c.tun.Apply(s, newSession); err != nil {
		slog.Error("cannot configure the tunnel", "error", err)
		return // the next round tries again, and follows with the direct rules
	}

	for _, a := range c.cfg.Addresses {
		vpn = append(vpn, netip.PrefixFrom(a.Addr(), a.Addr().BitLen()))
	}
	for _, p := range prefixes {
		if p.Bits() > 0 {
			vpn = append(vpn, p.Masked())
		}
	}
	for _, a := range excluded {
		a = a.Unmap()
		local = append(local, netip.PrefixFrom(a, a.BitLen()))
	}
	c.direct.sync(directNets{full: c.fullTunnel() && !split, vpn: vpn, local: local})
}

// fullTunnel: internet traffic goes to an exit. A config with a default route sends it unless the exit is none; a
// split config only once the user chose an exit, which adds the default routes.
func (c *client) fullTunnel() bool {
	if c.resp == nil || c.resp.AssignedExit == "" {
		return hasDefault(c.cfg.PeerAllowedIps)
	}
	return c.resp.AssignedExit != clientapi.ExitNone
}

func hasDefault(ps []netip.Prefix) bool {
	return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Bits() == 0 })
}

// defaultRoutes: 0.0.0.0/0, and ::/0 if the client has an IPv6 address.
func defaultRoutes(addrs []netip.Prefix) []netip.Prefix {
	out := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	if slices.ContainsFunc(addrs, func(p netip.Prefix) bool { return p.Addr().Is6() }) {
		out = append(out, netip.MustParsePrefix("::/0"))
	}
	return out
}

func (c *client) stop() {
	c.quality = quality{}
	c.direct.stop()
	if err := c.tun.Remove(); err != nil {
		slog.Warn("cannot remove the tunnel", "error", err)
	}
	if c.proc != nil {
		_ = c.proc.Close()
	}
	c.proc, c.endpoint = nil, netip.AddrPort{} // refresh reconnects, if the client starts again
}

// excluded are the addresses that always take the host's normal route: the coordinator and every jumper.
func (c *client) excluded() []netip.Addr {
	out := append([]netip.Addr{}, c.cfg.CoordinatorIps...)
	if c.addr.IsValid() {
		out = append(out, c.addr.Addr())
	}
	if c.resp != nil {
		for _, s := range c.resp.CoordinatorIps {
			if ip, err := netip.ParseAddr(s); err == nil {
				out = append(out, ip)
			}
		}
		for _, j := range c.resp.Jumpers {
			for _, ep := range jumperEndpoints(j) {
				out = append(out, ep.Addr())
			}
		}
	}
	return out
}

// jumperIp is the jumper's tunnel address, answered by whichever jumper the client is on. Before the first
// answer it is the first host of the config's first allowed network that is not a default route.
func (c *client) jumperIp() netip.Addr {
	if c.resp != nil {
		if ip, err := netip.ParseAddr(c.resp.JumperIp); err == nil {
			return ip
		}
	}
	for _, p := range c.cfg.PeerAllowedIps {
		if p.Bits() > 0 {
			return p.Masked().Addr().Next()
		}
	}
	return netip.Addr{}
}

func (c *client) mtu() int {
	if c.resp != nil && c.resp.Mtu > 0 {
		return c.resp.Mtu
	}
	if m, err := strconv.Atoi(c.cfg.Mtu); err == nil && m > 0 {
		return m
	}
	return defaultMtu
}

func (c *client) find(nodeId string) (clientapi.Jumper, bool) {
	if c.resp != nil && nodeId != "" {
		for _, j := range c.resp.Jumpers {
			if _, ok := jumperEndpoint(j); ok && j.NodeId == nodeId {
				return j, true
			}
		}
	}
	return clientapi.Jumper{}, false
}

// next is the first jumper in jumperOrder other than the current one that did not fail recently.
func (c *client) next(ok func(clientapi.Jumper) bool) (clientapi.Jumper, bool) {
	for _, j := range jumperOrder(c.resp, c.rng) {
		if j.NodeId != c.jumper.NodeId && c.now().Sub(c.failed[j.NodeId]) >= failedMemory && ok(j) {
			return j, true
		}
	}
	return clientapi.Jumper{}, false
}

// jumperOrder is the order jumpers are tried in: the preferred one, the healthy ones shuffled, the others
// shuffled, the draining ones last.
// nightReturn: a client that failed over away from its preferred jumper goes back once the coordinator sees it
// healthy, but only at night (03:00-05:00 local time) and at most once an hour, as the move drops the session.
func (c *client) nightReturn(j clientapi.Jumper) bool {
	now := c.now()
	if h := now.Hour(); h < 3 || h >= 5 || !j.Healthy || j.Draining || now.Sub(c.returnedAt) < time.Hour {
		return false
	}
	c.returnedAt = now
	return true
}

func jumperOrder(resp *clientapi.PollResponse, rng *rand.Rand) []clientapi.Jumper {
	if resp == nil {
		return nil
	}
	var preferred, healthy, other, draining []clientapi.Jumper
	for _, j := range resp.Jumpers {
		if _, ok := jumperEndpoint(j); !ok {
			continue
		}
		switch {
		case j.Draining:
			draining = append(draining, j)
		case j.NodeId == resp.PreferredJumper:
			preferred = append(preferred, j)
		case j.Healthy:
			healthy = append(healthy, j)
		default:
			other = append(other, j)
		}
	}
	out := preferred
	for _, group := range [][]clientapi.Jumper{healthy, other, draining} {
		rng.Shuffle(len(group), func(a, b int) { group[a], group[b] = group[b], group[a] })
		out = append(out, group...)
	}
	return out
}

func jumperEndpoint(j clientapi.Jumper) (netip.AddrPort, bool) {
	ip, err := netip.ParseAddr(j.Ip)
	if err != nil || j.Port <= 0 || j.Port > 65535 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(j.Port)), true
}

// jumperEndpoints are the addresses of j in the order they are tried: its IP, then its extra IPs. None without a
// valid IP and port.
func jumperEndpoints(j clientapi.Jumper) []netip.AddrPort {
	ep, ok := jumperEndpoint(j)
	if !ok {
		return nil
	}
	out := []netip.AddrPort{ep}
	for _, s := range j.ExtraIps {
		if ip, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.AddrPortFrom(ip.Unmap(), ep.Port()))
		}
	}
	return out
}

func jumperName(j clientapi.Jumper, ep netip.AddrPort) string {
	if j.NodeId == "" {
		return ep.String()
	}
	return j.NodeId + " (" + ep.String() + ")"
}

// allowedIps is the AllowedIPs calculator: the config's allowed IPs (without its default routes in split tunnel)
// minus the excluded addresses, which therefore keep the host's normal route. A default route also leaves out the
// host's own networks, as wg-quick does, so the LAN (and an SSH session from it) stays reachable. Split tunnel always
// keeps the VPN subnets (the poll's Subnets): a full-tunnel-only config would otherwise route nothing, not even the
// jumper and exit pings, and never leave split tunnel (lab, 2026-12-12).
func allowedIps(prefixes []netip.Prefix, split bool, exclude []netip.Addr, local, vpn []netip.Prefix) []netip.Prefix {
	if split {
		for _, p := range vpn {
			if !slices.Contains(prefixes, p) {
				prefixes = append(slices.Clone(prefixes), p)
			}
		}
	}
	var hosts []netip.Prefix
	for _, a := range exclude {
		a = a.Unmap()
		hosts = append(hosts, netip.PrefixFrom(a, a.BitLen()))
	}
	var out []netip.Prefix
	for _, p := range prefixes {
		parts := []netip.Prefix{p.Masked()}
		if p.Bits() == 0 {
			if split {
				continue
			}
			parts = subtract(parts, local)
		}
		out = append(out, subtract(parts, hosts)...)
	}
	return out
}

// subtract returns ps without the addresses of xs, as the fewest prefixes.
func subtract(ps, xs []netip.Prefix) []netip.Prefix {
	for _, x := range xs {
		var out []netip.Prefix
		for _, p := range ps {
			out = append(out, without(p, x.Masked())...)
		}
		ps = out
	}
	return ps
}

func without(p, x netip.Prefix) []netip.Prefix {
	if !p.Overlaps(x) {
		return []netip.Prefix{p}
	}
	if p.Bits() >= x.Bits() {
		return nil // p lies inside x
	}
	b := p.Addr().AsSlice()
	b[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	upper, _ := netip.AddrFromSlice(b)
	return append(without(netip.PrefixFrom(p.Addr(), p.Bits()+1), x), without(netip.PrefixFrom(upper, p.Bits()+1), x)...)
}

// deviceConfig is the wgp0 configuration. With newSession the peer is replaced, which drops its keys, and the
// listen port moves to a new random one, so neither a stale packet nor a handshake of the previous jumper reaches
// us: all jumpers share the key, and either would roam the endpoint back to the previous jumper.
func deviceConfig(cfg *Config, s TunnelSpec, newSession bool) (wgtypes.Config, error) {
	key, err := wgtypes.ParseKey(cfg.PrivateKey)
	if err != nil {
		return wgtypes.Config{}, fmt.Errorf("private key: %w", err)
	}
	pub, err := wgtypes.ParseKey(cfg.PeerPublicKey)
	if err != nil {
		return wgtypes.Config{}, fmt.Errorf("jumper public key: %w", err)
	}
	psk := wgtypes.Key{}
	if cfg.PeerPresharedKey != "" {
		if psk, err = wgtypes.ParseKey(cfg.PeerPresharedKey); err != nil {
			return wgtypes.Config{}, fmt.Errorf("preshared key: %w", err)
		}
	}
	ka := keepalive
	if n, err := strconv.Atoi(cfg.PeerKeepalive); err == nil && n > 0 {
		ka = time.Duration(n) * time.Second
	}
	allowed := make([]net.IPNet, 0, len(s.AllowedIps))
	for _, p := range s.AllowedIps {
		allowed = append(allowed, net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())})
	}
	c := wgtypes.Config{PrivateKey: &key, Peers: []wgtypes.PeerConfig{{PublicKey: pub, PresharedKey: &psk,
		Endpoint: net.UDPAddrFromAddrPort(s.Endpoint), PersistentKeepaliveInterval: &ka, ReplaceAllowedIPs: true,
		AllowedIPs: allowed}}}
	if newSession {
		port := 0 // the kernel binds a new random port
		c.ReplacePeers, c.ListenPort = true, &port
	}
	return c, nil
}
