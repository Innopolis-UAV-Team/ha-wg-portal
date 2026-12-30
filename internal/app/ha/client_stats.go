package ha

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/h44z/wg-portal/internal/domain"
	"github.com/h44z/wg-portal/pkg/clientapi"
)

const (
	statsInterval = 10 * time.Second // a client polls every 30 s, but redials and "poll now" bring polls closer together
	maxLinks      = 10
	maxSamples    = 20
	maxProbes     = 200 // a run of all jumpers and transports
	maxMs, maxBps = 10_000, 10e9
)

// statsOs are the systems of our clients, as runtime.GOOS names them.
var statsOs = []string{"windows", "linux", "android", "ios", "darwin"}

var statsTransports = []string{clientapi.TransportPlain, clientapi.TransportAwg, clientapi.TransportTls}

// ClientStats passes the quality figures of a poll on to the metrics, without the peer and its address. Any admitted peer can send
// anything, so names must be known ones, and lists and values are cut to what a real client sends in one window. A bad
// report is dropped and never fails the poll. One of our own hosts that can run transport probes gets the peer for them.
func (m *Manager) ClientStats(ctx context.Context, id domain.PeerIdentifier, clientIp string,
	s *clientapi.Stats) *clientapi.Probe {
	limitKey := id
	if s.SpeedTest != nil { // comes between two regular reports
		limitKey += "/speed"
	}
	if m.stats == nil || !m.statsAllowed(limitKey) {
		return nil
	}
	jumpers := []string{m.cfg.Ha.NodeId}
	if m.cfg.Ha.IsOrchestrator() {
		nodes, err := m.repo.GetHaNodes(ctx)
		if err != nil {
			slog.Warn("client stats: cannot load the nodes", "error", err)
			return nil
		}
		jumpers = nil
		for _, n := range nodes {
			jumpers = append(jumpers, n.NodeId)
		}
	}
	if t := s.SpeedTest; t != nil && (!slices.Contains(jumpers, t.Jumper) ||
		!slices.Contains(statsTransports, t.Transport) || t.Bps <= 0) {
		slog.Debug("client stats: dropped an invalid speed test")
		return nil
	}
	for _, l := range s.Links {
		if !slices.Contains(jumpers, l.Jumper) || !slices.Contains(statsTransports, l.Transport) {
			slog.Debug("client stats: dropped a report with an unknown jumper or transport")
			return nil
		}
	}
	peer, err := m.repo.GetPeer(ctx, id)
	if err != nil {
		slog.Warn("client stats: cannot load the peer", "error", err)
		return nil
	}
	asn := m.clientNetwork(peer, clientIp)
	os := s.Os
	if !slices.Contains(statsOs, os) {
		os = "other"
	}
	if s.SpeedTest != nil {
		t := *s.SpeedTest
		t.Bps = clamp(t.Bps, maxBps)
		m.stats.ObserveClientSpeedTest(os, asn, t)
		return nil
	}
	for _, l := range s.Links[:min(len(s.Links), maxLinks)] {
		m.stats.ObserveClientLink(os, asn, clampLink(l))
	}
	for _, move := range s.AutoMoves[:min(len(s.AutoMoves), maxSamples)] {
		if slices.Contains(statsTransports, move.From) && slices.Contains(statsTransports, move.To) {
			m.stats.ObserveClientAutoMove(os, asn, move)
		}
	}
	if !m.isOwnHost(id) {
		return nil
	}
	for _, p := range s.Probes[:min(len(s.Probes), maxProbes)] {
		if slices.Contains(jumpers, p.Jumper) && slices.Contains(statsTransports, p.Transport) {
			m.stats.ObserveClientProbe(asn, clampProbe(p))
		}
	}
	if !s.CanProbe {
		return nil
	}
	probe, err := m.clientProbe(ctx, peer)
	if err != nil {
		slog.Warn("client stats: no probe peer", "host", id, "error", err)
	}
	return probe
}

// statsAllowed limits a peer to one report per statsInterval, so it cannot outweigh the others.
func (m *Manager) statsAllowed(id domain.PeerIdentifier) bool {
	m.statsMu.Lock()
	defer m.statsMu.Unlock()
	now := m.now()
	if now.Sub(m.lastStatsAt[id]) < statsInterval {
		return false
	}
	if m.lastStatsAt == nil {
		m.lastStatsAt = map[domain.PeerIdentifier]time.Time{}
	}
	m.lastStatsAt[id] = now
	return true
}

func clamp(v, highest float64) float64 { return min(max(v, 0), highest) }

func clampRtt(ms []float64) []float64 {
	ms = slices.Clone(ms[:min(len(ms), maxSamples)])
	for i := range ms {
		ms[i] = clamp(ms[i], maxMs)
	}
	return ms
}

func clampProbe(p clientapi.ProbeStats) clientapi.ProbeStats {
	p.ConnectMs, p.RttMs, p.DownloadBps = clamp(p.ConnectMs, 60_000), clampRtt(p.RttMs), clamp(p.DownloadBps, maxBps)
	return p
}

func clampLink(l clientapi.LinkStats) clientapi.LinkStats {
	const maxSeconds = 7 * 24 * 3600
	count := func(v int) int { return min(max(v, 0), maxSamples) }

	l.RttMs = clampRtt(l.RttMs)
	l.ControlMs = clamp(l.ControlMs, maxMs)
	l.PeakRxBps, l.PeakTxBps = clamp(l.PeakRxBps, maxBps), clamp(l.PeakTxBps, maxBps)
	l.PingsSent = count(l.PingsSent)
	l.PingsLost = min(count(l.PingsLost), l.PingsSent)
	l.Connects, l.ConnectsFailed = count(l.Connects), count(l.ConnectsFailed)
	var sessions []clientapi.SessionStats
	for _, s := range l.Sessions[:min(len(l.Sessions), maxSamples)] {
		if s.Reason != clientapi.SessionPing && s.Reason != clientapi.SessionSwitch {
			continue
		}
		s.Seconds = clamp(s.Seconds, maxSeconds)
		s.Bytes = clamp(s.Bytes, maxSeconds*maxBps/8)
		sessions = append(sessions, s)
	}
	l.Sessions = sessions
	return l
}
