package wgpclient

import (
	"strings"
	"context"
	"math/rand/v2"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

type applied struct {
	spec       TunnelSpec
	newSession bool
}

// fakeTunnel records what the client applies; its kernel endpoint is the last applied one unless roamed is set.
type fakeTunnel struct {
	applies []applied
	removes int
	roamed  netip.AddrPort
	rx, tx  uint64
}

func (t *fakeTunnel) Apply(s TunnelSpec, newSession bool) error {
	t.applies = append(t.applies, applied{s, newSession})
	return nil
}

func (t *fakeTunnel) Endpoint() (netip.AddrPort, error) {
	if t.roamed.IsValid() {
		return t.roamed, nil
	}
	if len(t.applies) == 0 {
		return netip.AddrPort{}, nil
	}
	return t.last().spec.Endpoint, nil
}

func (t *fakeTunnel) Traffic() (rx, tx uint64, err error) { return t.rx, t.tx, nil }

func (t *fakeTunnel) LocalPrefixes() []netip.Prefix {
	return []netip.Prefix{netip.MustParsePrefix("192.168.77.0/24")}
}

func (t *fakeTunnel) Remove() error { t.removes++; return nil }

func (t *fakeTunnel) last() applied { return t.applies[len(t.applies)-1] }

var (
	epA = netip.MustParseAddrPort("192.168.77.11:51820")
	epB = netip.MustParseAddrPort("192.168.77.12:51820")
)

// lab is a client of a two-jumper cluster with two exits. A ping succeeds unless its target is down, or the
// jumper ping while the tunnel's endpoint is down.
type lab struct {
	c    *client
	tun  *fakeTunnel
	now  time.Time
	down map[string]bool // endpoints and ping targets
}

func newLab(t *testing.T, pickExit bool) *lab {
	cfg := &Config{PeerEndpoint: "192.168.77.11:51820", CoordinatorIps: []netip.Addr{netip.MustParseAddr("192.168.77.10")},
		PeerAllowedIps: []netip.Prefix{netip.MustParsePrefix("10.11.12.0/24"), netip.MustParsePrefix("0.0.0.0/0")}}
	l := &lab{tun: &fakeTunnel{}, now: time.Unix(1_000_000, 0), down: map[string]bool{}}
	l.c = newClient(cfg, l.tun, pickExit)
	l.c.now = func() time.Time { return l.now }
	l.c.rng = rand.New(rand.NewPCG(1, 2))
	l.c.ping = func(_ context.Context, ip netip.Addr) (time.Duration, bool) {
		if ip.String() == "10.11.12.1" && l.down[l.tun.last().spec.Endpoint.String()] {
			return 0, false
		}
		return 20 * time.Millisecond, !l.down[ip.String()]
	}
	return l
}

func pollResp() *clientapi.PollResponse {
	return &clientapi.PollResponse{Mode: clientapi.ModeClient, JumperIp: "10.11.12.1", PreferredJumper: "node-a",
		AssignedExit: "exit-a", Mtu: 1380, CoordinatorIps: []string{"192.168.77.10"},
		Jumpers: []clientapi.Jumper{{NodeId: "node-a", Ip: "192.168.77.11", Port: 51820, Healthy: true},
			{NodeId: "node-b", Ip: "192.168.77.12", Port: 51820, Healthy: true}},
		Exits: []clientapi.Exit{{PeerId: "exit-a", Name: "exit-a", TunnelIp: "10.11.12.20", Healthy: true},
			{PeerId: "exit-b", Name: "exit-b", TunnelIp: "10.11.12.21", Healthy: true}}}
}

func (l *lab) tick(n int) (exit string, set bool) {
	for range n {
		l.now = l.now.Add(healthInterval)
		exit, set = l.c.tick(context.Background())
	}
	return exit, set
}

func covers(ps []netip.Prefix, ip string) bool {
	for _, p := range ps {
		if p.Contains(netip.MustParseAddr(ip)) {
			return true
		}
	}
	return false
}

func TestAllowedIps(t *testing.T) {
	cfg := []netip.Prefix{netip.MustParsePrefix("10.11.12.0/24"), netip.MustParsePrefix("192.168.77.50/32"),
		netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	exclude := []netip.Addr{netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("203.0.113.11"),
		netip.MustParseAddr("203.0.113.12"), netip.MustParseAddr("2001:db8::10")}
	local := []netip.Prefix{netip.MustParsePrefix("192.168.77.0/24")}

	vpn := []netip.Prefix{netip.MustParsePrefix("10.11.12.0/24")}
	full := allowedIps(cfg, false, exclude, local, vpn)
	for _, ip := range []string{"8.8.8.8", "10.11.12.1", "203.0.113.13", "198.51.100.11", "192.168.77.50", "2001:db8::11"} {
		assert.True(t, covers(full, ip), ip)
	}
	for _, ip := range []string{"198.51.100.10", "203.0.113.11", "203.0.113.12", "2001:db8::10", "192.168.77.1"} {
		assert.False(t, covers(full, ip), "%s must keep the host's own route", ip)
	}
	for _, p := range full {
		assert.Equal(t, p.Masked(), p)
	}

	split := allowedIps(cfg, true, exclude, local, vpn)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.11.12.0/24"), netip.MustParsePrefix("192.168.77.50/32")}, split)
	// a full-tunnel-only config still routes the VPN subnets in split tunnel (jumper and exit pings)
	assert.Equal(t, vpn, allowedIps(cfg[2:], true, exclude, local, vpn))

	// a coordinator inside a configured network is still left out
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/32"), netip.MustParsePrefix("10.0.0.2/31")},
		allowedIps([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/30")}, false,
			[]netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil, nil))
}

func TestClientExcludesCoordinatorAndJumpers(t *testing.T) {
	l := newLab(t, false)
	l.c.update(pollResp())
	ips := l.tun.last().spec.AllowedIps
	for _, ip := range []string{"192.168.77.10", "192.168.77.11", "192.168.77.12"} {
		assert.False(t, covers(ips, ip), ip)
	}
	assert.True(t, covers(ips, "10.11.12.20"))
	assert.True(t, covers(ips, "8.8.8.8"))
	assert.Equal(t, 1380, l.tun.last().spec.Mtu)
}

func TestJumperOrder(t *testing.T) {
	resp := &clientapi.PollResponse{PreferredJumper: "p", Jumpers: []clientapi.Jumper{
		{NodeId: "d", Ip: "203.0.113.1", Port: 1, Healthy: true, Draining: true},
		{NodeId: "u", Ip: "203.0.113.2", Port: 1},
		{NodeId: "h", Ip: "203.0.113.3", Port: 1, Healthy: true},
		{NodeId: "p", Ip: "203.0.113.4", Port: 1},
		{NodeId: "x", Ip: "", Port: 1, Healthy: true}, // no address: never chosen
	}}
	var ids []string
	for _, j := range jumperOrder(resp, rand.New(rand.NewPCG(1, 2))) {
		ids = append(ids, j.NodeId)
	}
	assert.Equal(t, []string{"p", "h", "u", "d"}, ids)

	resp.Jumpers[3].Draining = true // a draining preferred jumper goes last too
	ids = nil
	for _, j := range jumperOrder(resp, rand.New(rand.NewPCG(1, 2))) {
		ids = append(ids, j.NodeId)
	}
	assert.Equal(t, []string{"h", "u"}, ids[:2])
}

func TestJumperFailoverStartsNewSession(t *testing.T) {
	l := newLab(t, false)
	l.c.update(pollResp())
	require.Equal(t, epA, l.tun.last().spec.Endpoint, "the preferred jumper first")
	l.tick(3)
	assert.Equal(t, epA, l.tun.last().spec.Endpoint)

	l.down[epA.String()] = true // node-a drops our WireGuard traffic
	l.tick(2)
	assert.Equal(t, epA, l.tun.last().spec.Endpoint, "2 failures are not enough")
	l.tick(1)
	assert.Equal(t, epB, l.tun.last().spec.Endpoint)
	assert.True(t, l.tun.last().newSession, "a jumper switch must start a new session")

	delete(l.down, epA.String()) // node-a is back: no flapping back
	l.tick(10)
	assert.Equal(t, epB, l.tun.last().spec.Endpoint)
	for _, a := range l.tun.applies[len(l.tun.applies)-10:] {
		assert.False(t, a.newSession)
	}

	// the coordinator moves the client off a draining jumper, unless the other one failed recently
	resp := pollResp()
	resp.Jumpers[1].Draining = true
	l.c.update(resp)
	assert.Equal(t, epB, l.tun.last().spec.Endpoint, "node-a failed less than failedMemory ago")
	l.now = l.now.Add(failedMemory)
	n := len(l.tun.applies)
	l.c.update(resp)
	assert.Equal(t, applied{l.tun.applies[n].spec, true}, l.tun.applies[n], "moving off a draining jumper starts a new session")
	assert.Equal(t, epA, l.tun.last().spec.Endpoint)
}

type offlineTunnel struct {
	*fakeTunnel
	offline bool
}

func (t *offlineTunnel) Offline() bool { return t.offline }

func TestNoFailoverWhileOffline(t *testing.T) {
	l := newLab(t, false)
	tun := &offlineTunnel{fakeTunnel: l.tun}
	l.c.tun = tun
	l.c.update(pollResp())
	l.down[epA.String()], l.down[epB.String()] = true, true
	l.tick(2)
	tun.offline = true
	n := len(l.tun.applies)
	l.tick(10)
	assert.Len(t, l.tun.applies, n, "the tunnel waits for the network as it is")
	assert.Equal(t, 0, l.tun.removes)

	tun.offline = false
	l.tick(2)
	assert.Equal(t, epA, l.tun.last().spec.Endpoint, "the failures from before do not count")
	l.tick(1)
	assert.Equal(t, epB, l.tun.last().spec.Endpoint)
}

type pingTunnel struct{ *fakeTunnel }

func (pingTunnel) Ping(context.Context, netip.Addr) (time.Duration, bool) { return time.Hour, true }

func TestTunnelsOwnPing(t *testing.T) {
	l := newLab(t, false)
	rtt, ok := newClient(l.c.cfg, pingTunnel{l.tun}, false).ping(t.Context(), netip.MustParseAddr("192.0.2.1"))
	assert.True(t, ok && rtt == time.Hour)
}

func TestEndpointPinning(t *testing.T) {
	l := newLab(t, false)
	l.c.update(pollResp())
	l.tun.roamed = epB // a packet of node-b roamed the peer
	n := len(l.tun.applies)
	l.tick(1)
	l.tun.roamed = netip.AddrPort{}
	assert.Equal(t, epA, l.tun.applies[n].spec.Endpoint)
	assert.True(t, l.tun.applies[n].newSession)
}

func TestAutoHeal(t *testing.T) {
	l := newLab(t, false)
	l.c.update(pollResp())
	l.down[epA.String()], l.down[epB.String()] = true, true
	l.tick(3) // A failed
	assert.Equal(t, epB, l.tun.last().spec.Endpoint)
	assert.Equal(t, 0, l.tun.removes)
	l.tick(3) // B failed: a full pass
	assert.Equal(t, 1, l.tun.removes)
	assert.True(t, l.tun.last().newSession)
	l.tick(6) // 30 s later, past the 5 s backoff
	assert.Equal(t, 2, l.tun.removes)
	l.tick(6) // the backoff is 10 s now, and 30 s passed
	assert.Equal(t, 3, l.tun.removes)
	assert.Equal(t, 40*time.Second, l.c.healBackoff)

	delete(l.down, epA.String())
	delete(l.down, epB.String())
	l.tick(1)
	assert.Equal(t, healMin, l.c.healBackoff, "a working jumper resets the backoff")
}

func TestNoExitSplitTunnel(t *testing.T) {
	l := newLab(t, false)
	l.c.update(pollResp())
	assert.True(t, covers(l.tun.last().spec.AllowedIps, "8.8.8.8"))

	l.down["10.11.12.20"], l.down["10.11.12.21"] = true, true
	l.tick(2)
	assert.True(t, covers(l.tun.last().spec.AllowedIps, "8.8.8.8"))
	exit, set := l.tick(1)
	assert.False(t, set, "no other exit answers")
	assert.Empty(t, exit)
	ips := l.tun.last().spec.AllowedIps
	assert.False(t, covers(ips, "8.8.8.8"), "no usable exit: split tunnel")
	assert.True(t, covers(ips, "10.11.12.20"), "the exits are still pinged through the tunnel")

	delete(l.down, "10.11.12.21")
	l.tick(1)
	assert.True(t, covers(l.tun.last().spec.AllowedIps, "8.8.8.8"), "an exit answers: full tunnel again")

	// a jumper failure does not count against the exits
	l.down[epA.String()] = true
	l.tick(2)
	assert.True(t, covers(l.tun.last().spec.AllowedIps, "8.8.8.8"))

	// exit none: split tunnel; no exits at all: the config as it is
	resp := pollResp()
	resp.AssignedExit = clientapi.ExitNone
	l.c.update(resp)
	assert.False(t, covers(l.tun.last().spec.AllowedIps, "8.8.8.8"))
	resp = pollResp()
	resp.Exits = nil
	l.c.update(resp)
	assert.True(t, covers(l.tun.last().spec.AllowedIps, "8.8.8.8"))
}

// A client on the interface default ("") only depends on an exit if the interface has a default exit.
func TestNoExitSplitOnlyWhenDependingOnExit(t *testing.T) {
	l := newLab(t, false)
	resp := pollResp()
	resp.AssignedExit = ""
	l.c.update(resp)
	l.down["10.11.12.20"], l.down["10.11.12.21"] = true, true
	l.tick(3)
	assert.True(t, covers(l.tun.last().spec.AllowedIps, "8.8.8.8"), "no default exit: never split for dead exits")

	resp = pollResp()
	resp.AssignedExit = ""
	resp.Exits[1].IsDefault = true
	l.c.update(resp)
	l.tick(1)
	assert.False(t, covers(l.tun.last().spec.AllowedIps, "8.8.8.8"), "the default exit is dead: split tunnel")
}

// A split config (no default route) uses an exit only once the user chose one, which adds the default routes.
func TestSplitConfigChosenExit(t *testing.T) {
	l := newLab(t, true)
	l.c.cfg.PeerAllowedIps = []netip.Prefix{netip.MustParsePrefix("10.69.0.0/24")}
	l.c.cfg.Addresses = []netip.Prefix{netip.MustParsePrefix("10.69.0.5/32"), netip.MustParsePrefix("fd00::5/128")}
	resp := pollResp()
	resp.AssignedExit = ""
	resp.Exits[0].IsDefault = true
	_, set := l.c.update(resp)
	assert.False(t, set, "no random exit for a split config")
	assert.False(t, covers(l.tun.last().spec.AllowedIps, "8.8.8.8"), "default: the config's routes")
	l.down["10.11.12.20"], l.down["10.11.12.21"] = true, true
	l.tick(3)
	assert.False(t, l.c.noExit, "dead exits do not matter to a split config")

	resp.AssignedExit = "exit-b"
	delete(l.down, "10.11.12.21")
	l.c.update(resp)
	ips := l.tun.last().spec.AllowedIps
	assert.True(t, covers(ips, "8.8.8.8"), "a chosen exit: full tunnel")
	assert.True(t, covers(ips, "2001:db8::1"), "and IPv6 too, the client has an IPv6 address")
	assert.True(t, covers(ips, "10.69.0.9"))
	assert.False(t, covers(ips, "192.168.77.11"), "the jumper stays outside")

	resp.AssignedExit = clientapi.ExitNone
	l.c.update(resp)
	assert.False(t, covers(l.tun.last().spec.AllowedIps, "8.8.8.8"))
}

func TestExitFailover(t *testing.T) {
	l := newLab(t, false)
	l.c.update(pollResp())
	l.down["10.11.12.20"] = true
	exit, set := l.tick(3)
	assert.True(t, set)
	assert.Equal(t, "exit-b", exit)
	assert.True(t, covers(l.tun.last().spec.AllowedIps, "8.8.8.8"), "exit-b answers: no split tunnel")
}

func TestFirstPollPicksExit(t *testing.T) {
	l := newLab(t, true)
	resp := pollResp()
	resp.AssignedExit = ""
	exit, set := l.c.update(resp)
	assert.True(t, set)
	assert.Contains(t, []string{"exit-a", "exit-b"}, exit)
	resp.AssignedExit = exit
	_, set = l.c.update(resp)
	assert.False(t, set)
	resp.AssignedExit = "" // the user chose the default later: kept
	_, set = l.c.update(resp)
	assert.False(t, set)

	l = newLab(t, false) // the state cache existed: no pick
	resp.AssignedExit = ""
	_, set = l.c.update(resp)
	assert.False(t, set)
}

// The coordinator is down: the cached answer alone brings the tunnel up and fails over between its jumpers.
func TestCachedStateWithoutCoordinator(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	resp := pollResp()
	resp.PreferredJumper = "node-b"
	require.NoError(t, saveJson(path, resp))
	cached, err := loadState(path)
	require.NoError(t, err)

	l := newLab(t, false)
	l.c.update(cached)
	assert.Equal(t, applied{l.tun.applies[0].spec, true}, l.tun.applies[0])
	assert.Equal(t, epB, l.tun.last().spec.Endpoint)
	assert.False(t, covers(l.tun.last().spec.AllowedIps, "192.168.77.10"))
	l.down[epB.String()] = true
	l.tick(3)
	assert.Equal(t, epA, l.tun.last().spec.Endpoint)
	assert.True(t, l.tun.last().newSession)
}

// No cache and no coordinator: the config's endpoint, with the jumper ping at the first host of its first network.
func TestStartFromConfig(t *testing.T) {
	l := newLab(t, false)
	l.tick(1)
	require.NotEmpty(t, l.tun.applies)
	assert.Equal(t, epA, l.tun.last().spec.Endpoint)
	assert.Equal(t, netip.MustParseAddr("10.11.12.1"), l.c.jumperIp())

	// the first answer names the same jumper: the session stays
	n := len(l.tun.applies)
	l.c.update(pollResp())
	assert.Equal(t, "node-a", l.c.jumper.NodeId)
	for _, a := range l.tun.applies[n:] {
		assert.False(t, a.newSession)
	}
}

func TestExitId(t *testing.T) {
	id, err := ExitId(pollResp(), "exit-b")
	require.NoError(t, err)
	assert.Equal(t, "exit-b", id)
	_, err = ExitId(pollResp(), "exit-c")
	assert.Error(t, err)
}

// A jumper switch must leave nothing of the old session: the peer is replaced (its keys are gone) and the listen
// port moves, so the old jumper can neither roam us back with a stale packet nor reach us with a handshake.
func TestDeviceConfigNewSession(t *testing.T) {
	priv, _ := wgtypes.GeneratePrivateKey()
	peer, _ := wgtypes.GeneratePrivateKey()
	cfg := &Config{PrivateKey: priv.String(), PeerPublicKey: peer.PublicKey().String(), PeerKeepalive: "15"}
	s := TunnelSpec{Endpoint: epB, AllowedIps: []netip.Prefix{netip.MustParsePrefix("10.11.12.0/24")}, Mtu: 1380}

	c, err := deviceConfig(cfg, s, true)
	require.NoError(t, err)
	assert.True(t, c.ReplacePeers)
	require.NotNil(t, c.ListenPort)
	assert.Equal(t, 0, *c.ListenPort, "0: the kernel binds a new random port")
	require.Len(t, c.Peers, 1)
	assert.Equal(t, epB.String(), c.Peers[0].Endpoint.String())
	assert.Equal(t, "15s", c.Peers[0].PersistentKeepaliveInterval.String())

	c, err = deviceConfig(cfg, s, false)
	require.NoError(t, err)
	assert.False(t, c.ReplacePeers, "a routine update keeps the session")
	assert.Nil(t, c.ListenPort)
}

// TestExtraIps: a jumper's other addresses are tried before the client leaves it; a poll does not pull it back to the
// main one; all of them keep the host's route; the config's fourth field carries them.
func TestExtraIps(t *testing.T) {
	l := newLab(t, false)
	resp := pollResp()
	resp.Jumpers[0].ExtraIps = []string{"192.168.78.11", "bad"}
	l.c.update(resp)
	assert.Equal(t, epA, l.tun.last().spec.Endpoint)
	assert.False(t, covers(l.tun.last().spec.AllowedIps, "192.168.78.11"), "an extra IP keeps the host's route")

	l.down[epA.String()] = true
	l.tick(3)
	extra := netip.MustParseAddrPort("192.168.78.11:51820")
	assert.Equal(t, extra, l.tun.last().spec.Endpoint, "node-a's extra IP before node-b")
	assert.Equal(t, "node-a", l.c.jumper.NodeId)
	l.tick(2)
	l.c.update(resp)
	assert.Equal(t, extra, l.tun.last().spec.Endpoint, "a poll keeps the extra IP")

	l.down[extra.String()] = true
	l.tick(3)
	assert.Equal(t, epB, l.tun.last().spec.Endpoint, "every address of node-a failed: node-b")

	cfg, err := ParseConfig(strings.NewReader("# wgp-jumper = node-a 192.168.77.11:51820 - 192.168.78.11,2001:db8::11\n" +
		plainConf))
	require.NoError(t, err)
	assert.Equal(t, []string{"192.168.78.11", "2001:db8::11"}, cfg.Jumpers[0].ExtraIps)
	_, err = ParseConfig(strings.NewReader("# wgp-jumper = node-a 192.168.77.11:51820 - x\n" + plainConf))
	assert.Error(t, err)
}

// After a failover the client goes back to its preferred jumper, but only at night and at most once an hour.
func TestNightReturn(t *testing.T) {
	resp := pollResp()
	resp.PreferredJumper = "node-b"
	l := newLab(t, false)
	l.now = time.Date(2026, 12, 21, 12, 0, 0, 0, time.Local)
	l.c.update(resp)
	require.Equal(t, epB, l.tun.last().spec.Endpoint)
	l.down[epB.String()] = true
	l.tick(3)
	require.Equal(t, epA, l.tun.last().spec.Endpoint)
	l.down[epB.String()] = false

	l.c.update(resp) // midday: stays
	assert.Equal(t, epA, l.tun.last().spec.Endpoint)
	l.now = time.Date(2026, 12, 22, 3, 30, 0, 0, time.Local)
	resp.Jumpers[1].Healthy = false // the coordinator does not see it yet: stays
	l.c.update(resp)
	assert.Equal(t, epA, l.tun.last().spec.Endpoint)
	resp.Jumpers[1].Healthy = true
	l.c.update(resp)
	assert.Equal(t, epB, l.tun.last().spec.Endpoint)

	l.down[epB.String()] = true // still broken from here: away again, and not back within the hour
	l.tick(3)
	require.Equal(t, epA, l.tun.last().spec.Endpoint)
	l.down[epB.String()] = false
	l.now = l.now.Add(30 * time.Minute)
	l.c.update(resp)
	assert.Equal(t, epA, l.tun.last().spec.Endpoint)
}
