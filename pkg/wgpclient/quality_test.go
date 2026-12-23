package wgpclient

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

func links(s *clientapi.Stats) map[string]clientapi.LinkStats {
	out := map[string]clientapi.LinkStats{}
	for _, l := range s.Links {
		out[l.Jumper+"/"+l.Transport] = l
	}
	return out
}

func TestQualityWindow(t *testing.T) {
	l := newLab(t, false)
	l.c.update(pollResp())
	l.tick(1) // comes up: this ping's RTT includes the handshake
	l.tun.rx = 5 << 20
	l.tick(3)
	a := links(l.c.quality.take())["node-a/plain"]
	assert.Equal(t, 1, a.Connects)
	assert.Equal(t, []float64{20, 20, 20}, a.RttMs)
	assert.Equal(t, 3, a.PingsSent)
	assert.Equal(t, float64(5<<20)*8/5, a.PeakRxBps)
	assert.Zero(t, a.PeakTxBps)

	l.tun.rx += 1000
	l.tick(1)
	a = links(l.c.quality.take())["node-a/plain"]
	assert.Zero(t, a.Connects, "the window starts anew")
	assert.Zero(t, a.PeakRxBps, "too little traffic to show the network's speed")

	// the session dies: the failures belong to the old jumper, the next connect to the new one
	l.down[epA.String()] = true
	l.tick(failThreshold)
	l.tun.rx = 0
	l.tick(1)
	got := links(l.c.quality.take())
	a = got["node-a/plain"]
	assert.Equal(t, 3, a.PingsLost)
	assert.Equal(t, []clientapi.SessionStats{{Seconds: 35, Bytes: 5<<20 + 1000, Reason: clientapi.SessionPing}}, a.Sessions)
	assert.Equal(t, 1, got["node-b/plain"].Connects)
	assert.Empty(t, got["node-b/plain"].Sessions)
}

func TestQualitySwitchSleepAndStop(t *testing.T) {
	l := newLab(t, false)
	l.c.update(pollResp())
	l.tick(3)
	resp := pollResp()
	resp.PreferredJumper = "node-b"
	l.c.update(resp)
	assert.Equal(t, []clientapi.SessionStats{{Seconds: 10, Reason: clientapi.SessionSwitch}},
		links(l.c.quality.take())["node-a/plain"].Sessions)

	l.tick(2)
	l.now = l.now.Add(8 * time.Hour)
	l.tick(1)
	b := links(l.c.quality.take())["node-b/plain"]
	assert.Equal(t, 1, b.Connects)
	assert.Zero(t, b.PingsSent, "nothing from before the sleep")

	l.tick(2)
	l.c.stop()
	assert.Empty(t, l.c.quality.take().Links)
}

func TestQualityBlockedTransport(t *testing.T) {
	l := newLab(t, false)
	l.c.strategy = func() string { return clientapi.TransportAuto }
	resp := pollResp()
	resp.Transports = []clientapi.Transport{{Kind: clientapi.TransportTls, Port: 443, Path: "/x"}}
	l.c.update(resp)
	l.down[epA.String()], l.down[epB.String()] = true, true
	l.tick(1)
	l.c.polledAt = l.now.Add(time.Second)
	l.tick(2*failThreshold - 1)
	s := l.c.quality.take()
	got := links(s)
	for _, jumper := range []string{"node-a/plain", "node-b/plain"} {
		assert.Equal(t, 1, got[jumper].ConnectsFailed, jumper)
		assert.Zero(t, got[jumper].PingsSent, "%s never came up: no loss", jumper)
	}
	assert.Equal(t, []clientapi.AutoMove{{From: clientapi.TransportPlain, To: clientapi.TransportTls}}, s.AutoMoves)
}

func TestMeasureControl(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := netip.MustParseAddrPort(ln.Addr().String())
	k := pathKey{"node-a", clientapi.TransportPlain}

	s := &clientapi.Stats{}
	measureControl(context.Background(), s, k, addr)
	require.Len(t, s.Links, 1, "also while the tunnel does not come up")
	assert.False(t, s.Links[0].ControlFailed)
	ln.Close()
	s = &clientapi.Stats{Links: []clientapi.LinkStats{{Jumper: "node-b", Transport: "plain"}, {Jumper: "node-a", Transport: "plain"}}}
	measureControl(context.Background(), s, k, addr)
	assert.False(t, s.Links[0].ControlFailed)
	assert.True(t, s.Links[1].ControlFailed)
	measureControl(context.Background(), nil, k, addr) // not shared
}

func TestWriteShareStats(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.conf")
	require.NoError(t, os.WriteFile(path, []byte("# wgp-strategy = awg\n"+plainConf), 0o600))
	for _, on := range []bool{true, false, true} {
		require.NoError(t, WriteShareStats(path, on))
		f, err := os.Open(path)
		require.NoError(t, err)
		cfg, err := ParseConfig(f)
		f.Close()
		require.NoError(t, err)
		assert.Equal(t, on, cfg.ShareStats)
		assert.Equal(t, "awg", cfg.Strategy)
	}
}
