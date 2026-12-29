package policyroute

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/h44z/wg-portal/internal/domain"
)

func TestIsOurRule(t *testing.T) {
	rule := func(pref, table int, iif string, mark uint32, src *net.IPNet) netlink.Rule {
		r := netlink.NewRule()
		r.Priority, r.Table, r.IifName, r.Mark, r.Src = pref, table, iif, mark, src
		return *r
	}
	src := &net.IPNet{IP: net.IPv4(10, 0, 0, 2), Mask: net.CIDRMask(32, 32)}
	cases := []struct {
		name string
		rule netlink.Rule
		want bool
	}{
		{"bypass", rule(domain.RulePrefBypass, unix.RT_TABLE_MAIN, "wg0", domain.PolicyBypassMark, nil), true},
		{"probe", rule(domain.RulePrefProbe, unix.RT_TABLE_MAIN, "wg0", 0, src), true},
		{"exit", rule(domain.RulePrefExit, domain.ExitRoutingTable(7), "wg0", 0, nil), true},
		// no default exit: replaced by an exit table later, so it must be ours to remove (lab, 2026-12-12)
		{"no default exit", rule(domain.RulePrefExit, unix.RT_TABLE_MAIN, "wg0", 0, nil), true},
		{"foreign table at our pref", rule(domain.RulePrefProbe, 100, "", 0, src), false},
		{"foreign rule without iif", rule(domain.RulePrefBypass, unix.RT_TABLE_MAIN, "", 0, nil), false},
		{"foreign exit pref", rule(domain.RulePrefExit, 200, "eth0", 0, nil), false},
		{"other pref", rule(5300, unix.RT_TABLE_MAIN, "wg0", domain.PolicyBypassMark, nil), false},
		{"overlay", rule(domain.RulePrefOverlay, domain.OverlayRoutingTable, "", 0, nil), true},
		{"foreign overlay pref", rule(domain.RulePrefOverlay, 100, "", 0, nil), false},
		{"client exit", rule(domain.RulePrefClientExit, domain.UnreachableRoutingTable, "wg0", 0, src), true},
		{"client none", rule(domain.RulePrefClientExit, unix.RT_TABLE_MAIN, "wg0", 0, src), true},
		{"foreign client exit pref", rule(domain.RulePrefClientExit, 100, "wg0", 0, src), false},
	}
	for _, c := range cases {
		if got := isOurRule(c.rule); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestDesiredRulesAndAntiSpoof(t *testing.T) {
	wg0 := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "wg0", Index: 5}}
	wgx1 := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "wgx1", Index: 7}}
	client := netip.MustParseAddr("10.11.12.5")
	spec := domain.PolicySpec{Interfaces: []domain.PolicyInterface{{
		Name:        "wg0",
		Addresses:   []netip.Prefix{netip.MustParsePrefix("10.11.12.1/24")},
		Exits:       []domain.PolicyExit{{Slot: 1, TunnelIps: []netip.Addr{netip.MustParseAddr("10.11.12.20")}}, {Slot: 2}},
		DefaultExit: 1,
		ClientExits: []domain.PolicyClientExit{{Source: client, Exit: 2}},
	}}}
	c := &Controller{}
	type got struct {
		pref, table int
		iif, src    string
	}
	var rules []got
	for _, r := range c.desiredRules(spec, map[string]netlink.Link{"wg0": wg0}, map[int]netlink.Link{1: wgx1}) {
		if r.Family != netlink.FAMILY_V4 {
			continue
		}
		g := got{pref: r.Priority, table: r.Table, iif: r.IifName}
		if r.Src != nil {
			g.src = r.Src.String()
		}
		rules = append(rules, g)
		assert.True(t, isOurRule(r), "%+v", g)
	}
	assert.Equal(t, []got{
		{domain.RulePrefOverlay, domain.OverlayRoutingTable, "", ""},
		{domain.RulePrefBypass, unix.RT_TABLE_MAIN, "wg0", ""},
		// wgx2 is missing, so its client fails closed
		{domain.RulePrefClientExit, domain.UnreachableRoutingTable, "wg0", "10.11.12.5/32"},
		{domain.RulePrefExit, domain.ExitRoutingTable(7), "wg0", ""},
	}, rules)

	assert.Equal(t, [][]string{
		{"-i", "wgx1", "-s", "10.11.12.20/32", "-o", "wg0", "-j", "ACCEPT"},
		{"-i", "wgx1", "-s", "10.11.12.0/24", "-j", "DROP"},
		{"-i", "wgx2", "-s", "10.11.12.0/24", "-j", "DROP"},
	}, antiSpoofRules(spec, families[0]))

	// without exits: no overlay rule and no exit rules
	spec.Interfaces[0].Exits = nil
	for _, r := range c.desiredRules(spec, map[string]netlink.Link{"wg0": wg0}, nil) {
		assert.Equal(t, domain.RulePrefBypass, r.Priority)
	}
}

func TestRouteKey(t *testing.T) {
	_, dst, _ := net.ParseCIDR("0.0.0.0/0")
	a := netlink.Route{Table: 9, Dst: dst, LinkIndex: 3, Type: unix.RTN_UNICAST}
	b := netlink.Route{Table: 9, LinkIndex: 3, Type: unix.RTN_UNICAST} // listed without Dst
	assert.Equal(t, routeKey(a, netlink.FAMILY_V4), routeKey(b, netlink.FAMILY_V4))
	u := netlink.Route{Table: 9, Dst: dst, Type: unix.RTN_UNREACHABLE}
	lo := netlink.Route{Table: 9, LinkIndex: 1, Type: unix.RTN_UNREACHABLE} // IPv6 lists them on lo
	assert.Equal(t, routeKey(u, netlink.FAMILY_V6), routeKey(lo, netlink.FAMILY_V6))
}

func TestMeshConfig(t *testing.T) {
	key, _ := wgtypes.GeneratePrivateKey()
	other, _ := wgtypes.GeneratePrivateKey()
	stale, _ := wgtypes.GeneratePrivateKey()
	link := domain.PolicyMeshLink{Index: 2, PublicKey: other.PublicKey().String(), Ip: "192.168.77.12"}

	// node 1: wgm2 listens on 51702 and sends to node 2's wgm1 on 51701
	cfg, err := meshConfig(key, 1, link, nil, []wgtypes.Peer{{PublicKey: stale.PublicKey()}, {PublicKey: other.PublicKey()}})
	require.NoError(t, err)
	assert.Equal(t, 51702, *cfg.ListenPort)
	assert.False(t, cfg.ReplacePeers, "the peer is updated in place, so its session survives")
	require.Len(t, cfg.Peers, 2)
	assert.Equal(t, wgtypes.PeerConfig{PublicKey: stale.PublicKey(), Remove: true}, cfg.Peers[0])
	p := cfg.Peers[1]
	assert.Equal(t, other.PublicKey(), p.PublicKey)
	assert.Equal(t, "192.168.77.12:51701", p.Endpoint.String())
	assert.Equal(t, 25*time.Second, *p.PersistentKeepaliveInterval)
	assert.True(t, p.ReplaceAllowedIPs)
	require.Len(t, p.AllowedIPs, 2)
	assert.Equal(t, []string{"0.0.0.0/0", "::/0"}, []string{p.AllowedIPs[0].String(), p.AllowedIPs[1].String()})

	cfg, err = meshConfig(key, 1, link, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}, nil)
	require.NoError(t, err)
	assert.Equal(t, 51602, *cfg.ListenPort, "the translator has the public port")
	assert.Equal(t, "127.0.0.1:40000", cfg.Peers[0].Endpoint.String())

	_, err = meshConfig(key, 1, domain.PolicyMeshLink{Index: 2, PublicKey: link.PublicKey, Ip: "nope"}, nil, nil)
	assert.Error(t, err)
}

func TestOverlayGateAndMeshRoutes(t *testing.T) {
	wg0 := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "wg0", Index: 5}}
	wgm2 := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "wgm2", Index: 9}}
	links := map[string]netlink.Link{"wg0": wg0}
	spec := domain.PolicySpec{Interfaces: []domain.PolicyInterface{{
		Name:         "wg0",
		Addresses:    []netip.Prefix{netip.MustParsePrefix("10.11.12.1/24")},
		PeerNetworks: []netip.Prefix{netip.MustParsePrefix("192.168.60.0/24"), netip.MustParsePrefix("192.168.70.0/24")},
		MeshRoutes: []domain.PolicyMeshRoute{
			{Dst: netip.MustParsePrefix("10.11.12.3/32"), Mesh: 2},
			{Dst: netip.MustParsePrefix("192.168.60.0/24"), Mesh: 2}, // the network behind the remote peer
			{Dst: netip.MustParsePrefix("10.11.12.9/32"), Mesh: 3},   // wgm3 does not exist (yet)
		},
	}}}
	overlay := func(meshLinks map[int]netlink.Link) []string {
		var out []string
		for _, r := range desiredRoutes(spec, links, nil, meshLinks) {
			assert.Equal(t, domain.OverlayRoutingTable, r.Table)
			out = append(out, fmt.Sprintf("%s dev %d src %s", r.Dst, r.LinkIndex, r.Src))
		}
		return out
	}
	rules := func() (prefs []int) {
		for _, r := range (&Controller{}).desiredRules(spec, links, nil) {
			if r.Family == netlink.FAMILY_V4 {
				prefs = append(prefs, r.Priority)
			}
		}
		return prefs
	}

	// gate: neither exits nor more than one jumper, so no overlay
	assert.False(t, spec.HasOverlay())
	assert.Empty(t, overlay(map[int]netlink.Link{2: wgm2}))
	assert.Equal(t, []int{domain.RulePrefBypass}, rules())

	spec.Mesh, spec.MeshIndex = true, 1
	assert.True(t, spec.HasOverlay())
	assert.Equal(t, []int{domain.RulePrefOverlay, domain.RulePrefBypass}, rules())
	assert.Equal(t, []string{
		"10.11.12.3/32 dev 9 src 169.254.87.1",   // this jumper's own source: replies come back over the mesh
		"192.168.60.0/24 dev 9 src 169.254.87.1", // replaces the dev wg0 route
		"10.11.12.0/24 dev 5 src 10.11.12.1",
		"192.168.70.0/24 dev 5 src 10.11.12.1",
		"169.254.87.2/32 dev 9 src <nil>", // the replies to jumper 2's own traffic
	}, overlay(map[int]netlink.Link{2: wgm2}))

	// without wgm2 the subnet route covers its peer, and its network stays on wg0
	assert.Equal(t, []string{
		"10.11.12.0/24 dev 5 src 10.11.12.1",
		"192.168.60.0/24 dev 5 src 10.11.12.1",
		"192.168.70.0/24 dev 5 src 10.11.12.1",
	}, overlay(nil))
}

func TestRealmChains(t *testing.T) {
	spec := domain.PolicySpec{Mesh: true, Interfaces: []domain.PolicyInterface{{
		Name: "wg0", Addresses: []netip.Prefix{netip.MustParsePrefix("10.69.0.1/23")},
		Exits: []domain.PolicyExit{{Slot: 1, TunnelIps: []netip.Addr{netip.MustParseAddr("10.69.0.9")}}},
	}}}
	fwd, acl, _ := chainRules(spec, families[0])
	assert.Empty(t, acl)
	assert.NotContains(t, fwd, []string{"-j", chainAcl})
	assert.Equal(t, []string{"-i", "wgx+", "-o", "wgm+", "-j", "ACCEPT"}, fwd[len(fwd)-1])
	assert.NotContains(t, fwd, []string{"-i", "wgm+", "-o", "wgx+", "-j", "ACCEPT"}, "the way out is the client's own jumper")

	spec.Realms = []domain.PolicyRealm{{Id: "ab"}}
	spec.Masquerade = []netip.Prefix{netip.MustParsePrefix("10.69.2.0/24")}
	fwd, acl, _ = chainRules(spec, families[0])
	assert.Equal(t, []string{"-j", chainAcl}, fwd[0], "before the ACCEPTs for the mesh and the exits")
	var lines []string
	for _, r := range acl {
		lines = append(lines, strings.Join(r, " "))
	}
	in, vpn := "-m set --match-set wgp-r-ab4 ", "-m set --match-set wgp-vpn4 "
	assert.Equal(t, []string{
		"-m conntrack --ctstate RELATED,ESTABLISHED -j RETURN",
		"-d 10.69.0.9/32 -j RETURN",
		in + "src " + in + "dst -j RETURN",
		in + "src " + vpn + "dst -p tcp -j REJECT --reject-with tcp-reset",
		in + "src " + vpn + "dst -j REJECT --reject-with icmp-admin-prohibited",
		vpn + "src " + in + "dst -p tcp -j REJECT --reject-with tcp-reset",
		vpn + "src " + in + "dst -j REJECT --reject-with icmp-admin-prohibited",
	}, lines)
	nat := natRules(spec, families[0])
	assert.Equal(t, [][]string{{"-o", "wg0", "-j", "RETURN"}, {"-s", "10.69.2.0/24", "-j", "MASQUERADE"}}, nat[3:])
	assert.Empty(t, aclRules(spec, families[1]), "IPv4 only")
}
