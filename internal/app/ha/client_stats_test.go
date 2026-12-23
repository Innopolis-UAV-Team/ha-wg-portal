package ha

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/h44z/wg-portal/internal/domain"
	"github.com/h44z/wg-portal/pkg/clientapi"
)

type fakeStatsSink struct {
	os, asn   []string
	links     []clientapi.LinkStats
	moves     []clientapi.AutoMove
	reporters map[string]int
	probes    []clientapi.ProbeStats
	speeds    []clientapi.SpeedStats
}

func (f *fakeStatsSink) ObserveClientLink(os, asn string, l clientapi.LinkStats) {
	f.os, f.asn, f.links = append(f.os, os), append(f.asn, asn), append(f.links, l)
}

func (f *fakeStatsSink) ObserveClientProbe(_ string, p clientapi.ProbeStats) {
	f.probes = append(f.probes, p)
}

func (f *fakeStatsSink) ObserveClientSpeedTest(_, _ string, s clientapi.SpeedStats) {
	f.speeds = append(f.speeds, s)
}

func (f *fakeStatsSink) SetClientReporters(perAsn map[string]int) { f.reporters = perAsn }

func (f *fakeStatsSink) ObserveClientAutoMove(_, _ string, move clientapi.AutoMove) {
	f.moves = append(f.moves, move)
}

func TestClientStats(t *testing.T) {
	m, repo, _ := newTestManager(t)
	ctx := domain.SetUserInfo(context.Background(), domain.SystemAdminContextUserInfo())
	require.NoError(t, repo.SaveHaNode(ctx, &domain.HaNode{NodeId: "node-a", PublicIp: "203.0.113.10"}))
	for _, id := range []domain.PeerIdentifier{"p", "q"} {
		require.NoError(t, repo.SavePeer(ctx, id, func(*domain.Peer) (*domain.Peer, error) {
			return &domain.Peer{Identifier: id, InterfaceIdentifier: "wg0"}, nil
		}))
	}
	now := time.Unix(1_000_000, 0)
	m.now = func() time.Time { return now }
	ok := clientapi.LinkStats{Jumper: "node-a", Transport: "awg", RttMs: []float64{12}, PingsSent: 6, PingsLost: 1}

	m.ClientStats(ctx, "p", "203.0.113.1", &clientapi.Stats{Links: []clientapi.LinkStats{ok}}) // no sink: ignored

	sink := &fakeStatsSink{}
	m.SetStatsSink(sink)
	m.ClientStats(ctx, "p", "203.0.113.1", &clientapi.Stats{Os: "windows", Links: []clientapi.LinkStats{ok}})
	assert.Equal(t, []clientapi.LinkStats{ok}, sink.links)
	assert.Equal(t, []string{"windows"}, sink.os)

	m.ClientStats(ctx, "p", "203.0.113.1", &clientapi.Stats{Links: []clientapi.LinkStats{ok}})
	assert.Len(t, sink.links, 1, "a second report at once is dropped")
	m.ClientStats(ctx, "q", "203.0.113.1", &clientapi.Stats{Links: []clientapi.LinkStats{ok}})
	assert.Len(t, sink.links, 2, "the limit is per peer")
	assert.Equal(t, "other", sink.os[1])

	for _, bad := range []clientapi.LinkStats{{Jumper: "evil", Transport: "awg"}, {Jumper: "node-a", Transport: "auto"}} {
		now = now.Add(statsInterval)
		m.ClientStats(ctx, "p", "203.0.113.1", &clientapi.Stats{Links: []clientapi.LinkStats{ok, bad}})
		assert.Len(t, sink.links, 2, bad)
	}

	now = now.Add(statsInterval)
	*sink = fakeStatsSink{}
	m.ClientStats(ctx, "p", "203.0.113.1", &clientapi.Stats{
		Links: slices.Repeat([]clientapi.LinkStats{{Jumper: "node-a", Transport: "plain",
			RttMs: slices.Repeat([]float64{-1, 1e9}, 50), ControlMs: 1e9, PingsSent: -5, PingsLost: 7, Connects: 1e6,
			PeakRxBps: 1e30, PeakTxBps: -1,
			Sessions: []clientapi.SessionStats{{Seconds: 1e12, Bytes: -1, Reason: "ping"}, {Reason: "<script>"}}}}, 50),
		AutoMoves: []clientapi.AutoMove{{From: "plain", To: "awg"}, {From: "plain", To: "x"}}})
	require.Len(t, sink.links, maxLinks)
	l := sink.links[0]
	require.Len(t, l.RttMs, maxSamples)
	assert.Equal(t, []float64{0, 10_000}, l.RttMs[:2])
	assert.Equal(t, 10_000.0, l.ControlMs)
	assert.Equal(t, []int{0, 0, maxSamples}, []int{l.PingsSent, l.PingsLost, l.Connects})
	assert.Equal(t, []float64{10e9, 0}, []float64{l.PeakRxBps, l.PeakTxBps})
	assert.Equal(t, []clientapi.SessionStats{{Seconds: 7 * 24 * 3600, Reason: "ping"}}, l.Sessions)
	assert.Equal(t, []clientapi.AutoMove{{From: "plain", To: "awg"}}, sink.moves)

	for _, s := range []clientapi.SpeedStats{{Jumper: "node-a", Transport: "awg", Bps: 1e30},
		{Jumper: "node-a", Transport: "awg", Bps: 5}, {Jumper: "evil", Transport: "awg", Bps: 5}, {Jumper: "node-a", Transport: "awg"}} {
		m.ClientStats(ctx, "p", "203.0.113.1", &clientapi.Stats{SpeedTest: &s, Links: []clientapi.LinkStats{ok}})
		if len(sink.speeds) == 1 && s.Bps == 5 {
			now = now.Add(statsInterval) // the second was dropped as too early; the rest is dropped as invalid
		}
	}
	assert.Equal(t, []clientapi.SpeedStats{{Jumper: "node-a", Transport: "awg", Bps: 10e9}}, sink.speeds)
	assert.Len(t, sink.links, maxLinks, "a speed test is a report of its own")
}
