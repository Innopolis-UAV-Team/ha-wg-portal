//go:build unix

// Package apple runs the managed client inside the VPN extension of InnoAccess for iPhone and Mac. Only the extension can
// configure the VPN interface, so Swift waits in Next, applies the Settings and answers with Give. Go never calls into
// Swift. The C functions around this are in the InnoAccess-apple repo; see docs/design/apple.md.
package apple

import (
	"bufio"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/h44z/wg-portal/pkg/clientapi"
	"github.com/h44z/wg-portal/pkg/wgpclient"
)

const settingsTimeout = 10 * time.Second // Swift itself gives up after 5 s

// Settings are the network settings of the VPN interface (NEPacketTunnelNetworkSettings).
type Settings struct {
	Mtu       int
	Addresses []netip.Prefix
	Routes    []netip.Prefix // into the tunnel
	Excluded  []netip.Prefix // of these, beside it
	Dns       []string
	Search    []string // DNS search domains
}

// Session is a running managed tunnel. It implements the interfaces of wgpclient's Tunnel for the core.
type Session struct {
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	want    chan Settings
	give    chan int
	pollNow chan struct{}
	cfg     *wgpclient.Config
	version string
	offline atomic.Bool
	live    atomic.Pointer[wgpclient.Live]
	ping    atomic.Pointer[pinger] // nil: no interface yet

	mu       sync.Mutex // guards the rest
	dev      *device.Device
	ifname   string
	settings Settings
	spec     wgpclient.TunnelSpec
	direct   []netip.Prefix // beside the tunnel: the addresses the user and the coordinator exclude
	applied  []netip.Prefix // direct, as in settings
	endpoint netip.AddrPort // invalid: no peer
}

// Start runs the managed config. The coordinator's answers are cached at statePath.
func Start(config, statePath, version string) (*Session, error) {
	cfg, err := wgpclient.ParseConfig(strings.NewReader(config))
	if err != nil {
		return nil, err
	}
	if !cfg.Managed() {
		return nil, errors.New("not a managed config")
	}
	s := &Session{done: make(chan struct{}), want: make(chan Settings), give: make(chan int, 1),
		pollNow: make(chan struct{}, 1), cfg: cfg, version: version}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	go func() {
		defer close(s.done)
		err := wgpclient.Run(s.ctx, cfg, version, wgpclient.Hooks{StatePath: statePath, Tunnel: s, PollNow: s.pollNow,
			Report:   func(l wgpclient.Live) { s.live.Store(&l) },
			Strategy: func() string { return cmp.Or(cfg.Strategy, clientapi.TransportAuto) }})
		if err != nil {
			slog.Error("the managed tunnel stopped", "error", err)
		}
	}()
	return s, nil
}

// Stop ends the tunnel. The interface itself belongs to the extension.
func (s *Session) Stop() {
	s.cancel()
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dev != nil {
		s.dev.Close()
	}
}

// Next waits until other network settings are wanted; false = the tunnel stopped. Every answer must be followed by Give.
func (s *Session) Next() (Settings, bool) {
	select {
	case w := <-s.want:
		return w, true
	case <-s.ctx.Done():
		return Settings{}, false
	}
}

// Give tells that the settings are applied, with the interface's file descriptor, which stays the caller's; -1 = they
// could not be applied.
func (s *Session) Give(fd int) {
	select {
	case s.give <- fd:
	default:
	}
}

// Choose tells the coordinator the user's choice and has the tunnel follow it at once. what is "node" (a node id or "any")
// or "exit" (a peer id, "none" or "default").
func (s *Session) Choose(what, choice string) error {
	co, err := wgpclient.NewCoordinator(s.cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
	defer cancel()
	switch what {
	case "node":
		_, err = wgpclient.ChooseJumper(ctx, co, choice)
	case "exit":
		_, err = wgpclient.ChooseExit(ctx, co, s.version, choice)
	default:
		err = fmt.Errorf("cannot choose %q", what)
	}
	if err != nil {
		return err
	}
	select {
	case s.pollNow <- struct{}{}:
	default:
	}
	return nil
}

// ReportSpeed sends the result of the app's speed test to the coordinator, if the user shares the statistics. The test
// itself cannot run here: it would bypass the tunnel.
func (s *Session) ReportSpeed(speed clientapi.SpeedStats) error {
	if !s.cfg.ShareStats {
		return nil
	}
	co, err := wgpclient.NewCoordinator(s.cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(s.ctx, 20*time.Second)
	defer cancel()
	return co.ReportSpeed(ctx, s.version, speed)
}

// Live is what the tunnel does now, nil before the first round.
func (s *Session) Live() *wgpclient.Live { return s.live.Load() }

// NetworkChanged tells that the device moved to another network, or has none.
func (s *Session) NetworkChanged(online bool) {
	s.offline.Store(!online)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !online || s.dev == nil {
		return
	}
	if err := s.dev.BindUpdate(); err != nil { // the old socket may be stuck on the old network
		slog.Warn("cannot renew the socket", "error", err)
		return
	}
	s.dev.SendKeepalivesToPeersWithCurrentKeypair()
}

// Offline implements wgpclient.OfflineTunnel.
func (s *Session) Offline() bool { return s.offline.Load() }

// Ping implements wgpclient.PingTunnel.
func (s *Session) Ping(ctx context.Context, ip netip.Addr) (time.Duration, bool) {
	if p := s.ping.Load(); p != nil {
		return p.ping(ctx, ip)
	}
	return 0, false
}

// Apply implements wgpclient.Tunnel.
func (s *Session) Apply(spec wgpclient.TunnelSpec, newSession bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.apply(spec, newSession)
}

// ApplyDirect implements wgpclient.DirectTunnel. Only addresses can be direct: websites need the DNS forwarder, whose
// questions would bypass the tunnel like everything the extension sends.
func (s *Session) ApplyDirect(d wgpclient.Direct) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Equal(d.Prefixes, s.direct) {
		return nil
	}
	old := s.direct
	s.direct = d.Prefixes
	if s.ctx.Err() != nil || !s.endpoint.IsValid() {
		return nil // the next Apply uses them
	}
	spec := s.spec
	spec.Endpoint = s.endpoint
	if err := s.apply(spec, false); err != nil {
		s.direct = old // a list the system does not take must not stop the VPN
		return err
	}
	return nil
}

// FlushDns implements wgpclient.DirectTunnel: no website is direct, so there is nothing to look up again.
func (s *Session) FlushDns() {}

// apply is Apply; the caller holds mu.
func (s *Session) apply(spec wgpclient.TunnelSpec, newSession bool) error {
	fresh := s.dev == nil
	newSession = newSession || fresh || !s.endpoint.IsValid()
	if !newSession && reflect.DeepEqual(spec, s.spec) && slices.Equal(s.direct, s.applied) {
		return nil // every round of the core; settingsFor is slow with a long list
	}
	settings := s.settingsFor(spec)
	if fresh || !reflect.DeepEqual(settings, s.settings) {
		if err := s.configure(settings); err != nil {
			return err
		}
	}
	s.applied = s.direct
	conf, err := s.uapi(spec, fresh, newSession)
	if err != nil {
		return err
	}
	if err := s.dev.IpcSet(conf); err != nil {
		return err
	}
	if fresh {
		s.dev.DisableSomeRoamingForBrokenMobileSemantics() // also for the peers set later: Endpoint never moves
		if err := s.dev.Up(); err != nil {
			return err
		}
	}
	s.spec, s.endpoint = spec, spec.Endpoint
	slog.Info("tunnel configured", "endpoint", spec.Endpoint, "newSession", newSession)
	return nil
}

// settingsFor turns the core's networks, a full tunnel cut into many around the nodes, back into a default route with
// exceptions: the system treats a VPN with a default route as the main connection.
func (s *Session) settingsFor(spec wgpclient.TunnelSpec) Settings {
	out := Settings{Mtu: spec.Mtu, Addresses: s.cfg.Addresses}
	routes := wgpclient.SubtractPrefixes(spec.AllowedIps, s.direct)
	for _, all := range []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")} {
		var family []netip.Prefix
		full := false
		for _, p := range routes {
			if p.Addr().Is4() == all.Addr().Is4() {
				family = append(family, p)
				full = full || p.Bits() < 8
			}
		}
		if !full {
			out.Routes = append(out.Routes, family...)
			continue
		}
		out.Routes = append(out.Routes, all)
		out.Excluded = append(out.Excluded, wgpclient.SubtractPrefixes([]netip.Prefix{all}, family)...)
	}
	for _, d := range s.cfg.Dns {
		if _, err := netip.ParseAddr(d); err == nil {
			out.Dns = append(out.Dns, d)
		} else {
			out.Search = append(out.Search, d)
		}
	}
	return out
}

// configure has Swift apply the settings and, the first time, starts WireGuard on the interface.
func (s *Session) configure(settings Settings) error {
	select { // an answer that came after its deadline
	case <-s.give:
	default:
	}
	deadline := time.NewTimer(settingsTimeout)
	defer deadline.Stop()
	select {
	case s.want <- settings:
	case <-s.ctx.Done():
		return s.ctx.Err()
	case <-deadline.C:
		return errors.New("nobody applies the network settings")
	}
	fd := -1
	select {
	case fd = <-s.give:
	case <-s.ctx.Done():
		return s.ctx.Err()
	case <-deadline.C:
		return errors.New("the system did not apply the network settings in time")
	}
	if fd < 0 {
		return errors.New("the system did not apply the network settings")
	}
	slog.Info("network settings applied", "routes", len(settings.Routes), "excluded", len(settings.Excluded), "mtu", settings.Mtu)
	if s.dev == nil {
		if err := s.start(fd); err != nil {
			return err
		}
	}
	s.settings = settings
	return nil
}

func (s *Session) start(fd int) error {
	fd, err := unix.Dup(fd)
	if err != nil {
		return err
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return err
	}
	tunDev, err := openTun(os.NewFile(uintptr(fd), "tun"))
	if err != nil {
		return err
	}
	s.ifname, _ = tunDev.Name()
	var src netip.Addr
	for _, a := range slices.Backward(s.cfg.Addresses) {
		if a.Addr().Is4() {
			src = a.Addr()
		}
	}
	p := newPinger(tunDev, src)
	s.ping.Store(p)
	s.dev = device.NewDevice(p, conn.NewStdNetBind(), &device.Logger{Verbosef: device.DiscardLogf,
		Errorf: func(format string, args ...any) { slog.Warn("wireguard: " + fmt.Sprintf(format, args...)) }})
	return nil
}

// openTun is a variable for the tests, which have no utun outside macOS.
var openTun = func(f *os.File) (tun.Device, error) { return tun.CreateTUNFromFile(f, 0) }

func (s *Session) uapi(spec wgpclient.TunnelSpec, fresh, newSession bool) (string, error) {
	var b strings.Builder
	key := func(name, value string) error {
		raw, err := base64.StdEncoding.DecodeString(value)
		if err != nil || len(raw) != device.NoisePublicKeySize {
			return errors.New("invalid " + name)
		}
		fmt.Fprintf(&b, "%s=%s\n", name, hex.EncodeToString(raw))
		return nil
	}
	if fresh {
		if err := key("private_key", s.cfg.PrivateKey); err != nil {
			return "", err
		}
	}
	if newSession { // a new port too, see wgpclient.Tunnel
		b.WriteString("listen_port=0\nreplace_peers=true\n")
	}
	if err := key("public_key", s.cfg.PeerPublicKey); err != nil {
		return "", err
	}
	if !newSession {
		b.WriteString("update_only=true\n")
	}
	if s.cfg.PeerPresharedKey != "" {
		if err := key("preshared_key", s.cfg.PeerPresharedKey); err != nil {
			return "", err
		}
	}
	keepalive, err := strconv.Atoi(cmp.Or(s.cfg.PeerKeepalive, "25"))
	if err != nil {
		keepalive = 25
	}
	fmt.Fprintf(&b, "endpoint=%s\npersistent_keepalive_interval=%d\nreplace_allowed_ips=true\n", spec.Endpoint, keepalive)
	for _, p := range spec.AllowedIps {
		fmt.Fprintf(&b, "allowed_ip=%s\n", p)
	}
	return b.String(), nil
}

// Endpoint implements wgpclient.Tunnel.
func (s *Session) Endpoint() (netip.AddrPort, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.endpoint, nil
}

// Traffic implements wgpclient.Tunnel.
func (s *Session) Traffic() (rx, tx uint64, err error) {
	sc := bufio.NewScanner(strings.NewReader(s.Uapi()))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		switch k {
		case "rx_bytes":
			rx, err = strconv.ParseUint(v, 10, 64)
		case "tx_bytes":
			tx, err = strconv.ParseUint(v, 10, 64)
		}
		if err != nil {
			return 0, 0, err
		}
	}
	return rx, tx, nil
}

// Uapi is WireGuard's own state, for the app's tunnel view; it holds the private key. "" before there is an interface.
func (s *Session) Uapi() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dev == nil {
		return ""
	}
	conf, _ := s.dev.IpcGet()
	return conf
}

// LocalPrefixes implements wgpclient.Tunnel.
func (s *Session) LocalPrefixes() []netip.Prefix {
	s.mu.Lock()
	own := s.ifname
	s.mu.Unlock()
	ifaces, err := net.Interfaces()
	if err != nil {
		slog.Warn("cannot list the networks", "error", err)
		return nil
	}
	var out []netip.Prefix
	for _, i := range ifaces {
		if i.Name == own || i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && !p.Addr().IsLinkLocalUnicast() {
				out = append(out, p.Masked())
			}
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return cmp.Or(a.Addr().Compare(b.Addr()), a.Bits()-b.Bits()) })
	return slices.Compact(out)
}

// Remove implements wgpclient.Tunnel. It drops the peer but keeps the interface, as on Windows: traffic waits instead of
// leaving beside the tunnel.
func (s *Session) Remove() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.endpoint = netip.AddrPort{}
	if s.dev == nil {
		return nil
	}
	return s.dev.IpcSet("replace_peers=true\n")
}
