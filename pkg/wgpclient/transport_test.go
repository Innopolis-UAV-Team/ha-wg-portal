package wgpclient

import (
	"context"
	"encoding/base64"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

var awgTransport = clientapi.Transport{Kind: clientapi.TransportAwg, Port: 51801, Awg: map[string]string{
	"S1": "20", "S2": "20", "S3": "20", "S4": "20",
	"HeaderProtectionKey": base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))}}

func isLocal(ep netip.AddrPort) bool { return ep.Addr() == netip.MustParseAddr("127.0.0.1") }

func TestTransportSwitch(t *testing.T) {
	l := newLab(t, false)
	defer l.c.stop()
	strategy := ""
	l.c.strategy = func() string { return strategy }
	resp := pollResp()
	resp.Transports = []clientapi.Transport{awgTransport}
	l.c.update(resp)
	assert.Equal(t, epA, l.tun.last().spec.Endpoint, "plain by default")

	strategy = clientapi.TransportAwg
	l.tick(1)
	first := l.tun.last()
	assert.True(t, isLocal(first.spec.Endpoint), first.spec.Endpoint)
	assert.True(t, first.newSession)
	assert.False(t, covers(first.spec.AllowedIps, "192.168.77.11"), "the jumper stays outside of the tunnel")
	assert.True(t, covers(first.spec.AllowedIps, "8.8.8.8"))
	l.c.update(resp)
	l.tick(3)
	assert.Equal(t, first.spec, l.tun.last().spec, "no reconnect while nothing changes")
	assert.False(t, l.tun.last().newSession)

	// a jumper switch gets a processor of its own
	l.down[first.spec.Endpoint.String()] = true
	l.tick(3)
	second := l.tun.last()
	assert.Equal(t, "node-b", l.c.jumper.NodeId)
	assert.Equal(t, epB, l.c.addr)
	assert.NotEqual(t, first.spec.Endpoint, second.spec.Endpoint)
	assert.True(t, isLocal(second.spec.Endpoint))

	// a new profile reconnects to the same jumper, and so does plain
	changed := pollResp()
	changed.Transports = []clientapi.Transport{{Kind: clientapi.TransportAwg, Port: 51802, Awg: awgTransport.Awg}}
	l.c.update(changed)
	assert.Equal(t, "node-b", l.c.jumper.NodeId)
	assert.NotEqual(t, second.spec.Endpoint, l.tun.last().spec.Endpoint)
	assert.True(t, l.tun.last().newSession)
	strategy = clientapi.TransportPlain
	l.tick(1)
	assert.Equal(t, epB, l.tun.last().spec.Endpoint)
	assert.Nil(t, l.c.proc)

	// not offered any more: plain
	strategy = clientapi.TransportAwg
	l.c.update(pollResp())
	assert.Equal(t, clientapi.TransportPlain, l.c.via.Kind)
}

func TestTransportThatCannotConnect(t *testing.T) {
	l := newLab(t, false)
	l.c.strategy = func() string { return clientapi.TransportAwg }
	resp := pollResp()
	resp.Transports = []clientapi.Transport{{Kind: clientapi.TransportAwg, Port: 51801}} // no profile
	l.c.update(resp)
	assert.Empty(t, l.tun.applies, "never plain WireGuard instead")
	l.tick(failThreshold)
	assert.Equal(t, "node-b", l.c.jumper.NodeId, "it counts as failed pings")
	l.now = l.now.Add(time.Hour)
	l.c.update(func() *clientapi.PollResponse {
		r := pollResp()
		r.Transports = []clientapi.Transport{awgTransport}
		return r
	}())
	assert.True(t, isLocal(l.tun.last().spec.Endpoint), "a usable profile connects")
	l.c.stop()
}

// TestTls: the processor dials nothing for a jumper without a TLS name, which counts as a failed jumper.
func TestTls(t *testing.T) {
	l := newLab(t, false)
	defer l.c.stop()
	l.c.strategy = func() string { return clientapi.TransportTls }
	resp := pollResp()
	resp.Transports = []clientapi.Transport{{Kind: clientapi.TransportTls, Port: 443, Path: "/secret"}}
	for i := range resp.Jumpers {
		if resp.Jumpers[i].NodeId == "node-b" {
			resp.Jumpers[i].TlsHost = "www.example.com"
		}
	}
	l.c.update(resp)
	assert.Empty(t, l.tun.applies, "never plain WireGuard instead")
	l.tick(failThreshold)
	assert.Equal(t, "node-b", l.c.jumper.NodeId)
	assert.True(t, isLocal(l.tun.last().spec.Endpoint))
	assert.False(t, covers(l.tun.last().spec.AllowedIps, "192.168.77.12"), "the jumper stays outside of the tunnel")
}

const plainConf = `[Interface]
PrivateKey = cHJpdmF0ZXByaXZhdGVwcml2YXRlcHJpdmF0ZTAwMDA=
Address = 10.11.12.5/32

[Peer]
PublicKey = c2VydmVyc2VydmVyc2VydmVyc2VydmVyc2VydmVyMDA=
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0
`

// TestBootstrap: before any answer the client uses the transports and jumpers of its config.
func TestBootstrap(t *testing.T) {
	raw := "# wgp-jumper = node-a 192.168.77.11:51820 www.example.com\n# wgp-jumper = node-b 192.168.77.12:51820 -\n" +
		"# wgp-transport = " + awgTransport.String() + "\n# wgp-transport = tls 443 /secret\n# wgp-strategy = awg\n" +
		strings.Replace(plainConf, "vpn.example.com", "192.168.77.12", 1)
	cfg, err := ParseConfig(strings.NewReader(raw))
	require.NoError(t, err)
	assert.Equal(t, awgTransport, cfg.Transports[0])
	assert.Equal(t, "/secret", cfg.Transports[1].Path)
	assert.Equal(t, []string{"www.example.com", ""}, []string{cfg.Jumpers[0].TlsHost, cfg.Jumpers[1].TlsHost})

	l := newLab(t, true)
	l.c = newClient(cfg, l.tun, true)
	l.c.ping = func(context.Context, netip.Addr) (time.Duration, bool) { return 0, true }
	defer l.c.stop()
	l.tick(1)
	assert.Equal(t, "node-b", l.c.jumper.NodeId, "the jumper of the config's endpoint")
	assert.True(t, isLocal(l.tun.last().spec.Endpoint))
	for _, ip := range []string{"192.168.77.11", "192.168.77.12"} {
		assert.False(t, covers(l.tun.last().spec.AllowedIps, ip), ip)
	}

	cfg.PeerEndpoint = "does-not-resolve.invalid:51820"
	l.c.stop()
	l.c = newClient(cfg, l.tun, true)
	l.c.ping = func(context.Context, netip.Addr) (time.Duration, bool) { return 0, true }
	l.tick(1)
	assert.NotEmpty(t, l.c.jumper.NodeId, "a listed jumper when the endpoint does not resolve")
}

// TestFailedTransportRemovesPlain: the running plain tunnel does not survive a switch to a transport that cannot start.
func TestFailedTransportRemovesPlain(t *testing.T) {
	l := newLab(t, false)
	strategy := ""
	l.c.strategy = func() string { return strategy }
	resp := pollResp()
	resp.Transports = []clientapi.Transport{{Kind: clientapi.TransportAwg, Port: 51801, Awg: map[string]string{"I1": "new"}}}
	l.c.update(resp)
	require.Equal(t, epA, l.tun.last().spec.Endpoint)
	strategy = clientapi.TransportAwg
	l.tick(1)
	assert.Equal(t, 1, l.tun.removes)
}

// TestFullTunnelOnlyFailover: a config that routes only 0.0.0.0/0 still leaves a dead jumper before the first answer.
func TestFullTunnelOnlyFailover(t *testing.T) {
	cfg := &Config{PeerEndpoint: "192.168.77.11:51820", PeerAllowedIps: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		JumperIp: "10.11.12.1", Jumpers: []clientapi.Jumper{{NodeId: "node-a", Ip: "192.168.77.11", Port: 51820},
			{NodeId: "node-b", Ip: "192.168.77.12", Port: 51820}}}
	l := newLab(t, true)
	l.c = newClient(cfg, l.tun, true)
	l.c.ping = func(context.Context, netip.Addr) (time.Duration, bool) { return 0, false }
	l.tick(failThreshold)
	assert.Equal(t, "node-b", l.c.jumper.NodeId)
}

// TestUnresolvedEndpointStaysDown: without jumpers and with a dead name, an answer must not bring back the old endpoint:
// its address is no longer excluded, so the tunnel would carry itself.
func TestUnresolvedEndpointStaysDown(t *testing.T) {
	l := newLab(t, true)
	cfg := &Config{PeerEndpoint: "203.0.113.9:51820", PeerAllowedIps: []netip.Prefix{
		netip.MustParsePrefix("10.11.12.0/24"), netip.MustParsePrefix("0.0.0.0/0")}}
	l.c = newClient(cfg, l.tun, true)
	l.c.ping = func(context.Context, netip.Addr) (time.Duration, bool) { return 0, false }
	l.tick(1)
	require.NotEmpty(t, l.tun.applies)
	cfg.PeerEndpoint = "does-not-resolve.invalid:51820"
	l.tick(failThreshold)
	l.c.update(&clientapi.PollResponse{Mode: clientapi.ModeClient})
	for _, a := range l.tun.applies {
		assert.False(t, covers(a.spec.AllowedIps, "203.0.113.9"))
	}
}

func TestWriteStrategy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wgp.conf")
	require.NoError(t, os.WriteFile(path, []byte(plainConf), 0o600))
	require.NoError(t, WriteStrategy(path, "awg"))
	require.NoError(t, WriteStrategy(path, "plain"))
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "# wgp-strategy = plain\n"+plainConf, string(raw))
	assert.ErrorContains(t, WriteStrategy(path, "quic"), "unknown transport")
}

// TestAutoStrategy: auto starts with plain, moves to the next offered transport only after a full round over every
// jumper failed, wraps around, remembers what worked, and starts with what was remembered.
func TestAutoStrategy(t *testing.T) {
	l := newLab(t, false)
	var worked []string
	l.c.strategy = func() string { return clientapi.TransportAuto }
	l.c.autoWorked = func(kind string) { worked = append(worked, kind) }
	resp := pollResp()
	resp.Transports = []clientapi.Transport{awgTransport, {Kind: clientapi.TransportTls, Port: 443, Path: "/secret"}}
	l.c.update(resp)
	t.Cleanup(func() { l.c.stop() })
	l.tick(1)
	assert.Equal(t, clientapi.TransportPlain, l.c.via.Kind)

	l.down[epA.String()], l.down[epB.String()] = true, true // plain WireGuard blocked, or the host offline
	l.tick(6)
	assert.Equal(t, clientapi.TransportPlain, l.c.via.Kind, "no coordinator answer either: offline, it stays")
	polled := func() { l.c.polledAt = l.now }
	l.tick(3)
	assert.Equal(t, clientapi.TransportPlain, l.c.via.Kind, "one failed jumper: the next jumper, same transport")
	polled() // the coordinator answers: online, the transport is blocked
	l.tick(3)
	assert.Equal(t, clientapi.TransportAwg, l.c.via.Kind, "a full round failed: the next transport")
	l.tick(1)
	assert.Equal(t, []string{clientapi.TransportPlain, clientapi.TransportAwg}, worked)

	l.down["10.11.12.1"] = true // nothing gets through: tls (it cannot start here, no TLS host), then plain again
	l.tick(3)
	polled()
	l.tick(3)
	assert.Equal(t, clientapi.TransportTls, l.c.via.Kind)
	assert.False(t, l.c.endpoint.IsValid())
	l.tick(6)
	assert.Equal(t, clientapi.TransportTls, l.c.via.Kind, "the answer before the move does not count for tls")
	polled()
	l.tick(6)
	assert.Equal(t, clientapi.TransportPlain, l.c.via.Kind, "after the last one: from the start")
	assert.Len(t, worked, 2, "nothing worked meanwhile")

	l2 := newLab(t, false)
	l2.c.strategy, l2.c.autoKind = func() string { return clientapi.TransportAuto }, clientapi.TransportAwg
	l2.c.update(resp)
	t.Cleanup(func() { l2.c.stop() })
	l2.tick(1)
	assert.Equal(t, clientapi.TransportAwg, l2.c.via.Kind, "starts with the remembered transport")
	want := clientapi.TransportTls
	l2.c.strategy = func() string { return want }
	l2.tick(1)
	want = clientapi.TransportAuto
	l2.tick(1)
	assert.Equal(t, clientapi.TransportPlain, l2.c.via.Kind, "auto chosen again: from the start")
}

// TestHooks: wg-quick hooks are read in file order, and on Linux run by bash with %i as the interface name.
func TestHooks(t *testing.T) {
	raw := strings.Replace(plainConf, "Address = 10.11.12.5/32\n", "Address = 10.11.12.5/32\n"+
		"PostUp = echo one >> %i.log\nPostUp = echo two >> %i.log\nPreDown = true\nPostDown = ip rule del x || true\n", 1)
	cfg, err := ParseConfig(strings.NewReader(raw))
	require.NoError(t, err)
	assert.Equal(t, []string{"echo one >> %i.log", "echo two >> %i.log"}, cfg.PostUp)
	assert.Equal(t, []string{"true"}, cfg.PreDown)
	assert.Equal(t, []string{"ip rule del x || true"}, cfg.PostDown)
	assert.Empty(t, cfg.PreUp)
}
