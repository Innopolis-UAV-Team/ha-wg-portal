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
)

var statsTransports = []string{clientapi.TransportPlain, clientapi.TransportAwg, clientapi.TransportTls}

// ClientStats passes the quality figures of a poll on to the metrics, without the peer and its address. Any admitted peer can send
// anything, so names must be known ones, and lists and values are cut to what a real client sends in one window. A bad
// report is dropped and never fails the poll.
func (m *Manager) ClientStats(ctx context.Context, id domain.PeerIdentifier, clientIp string,
	s *clientapi.Stats) {
	if m.stats == nil || !m.statsAllowed(id) {
		return
	}
	jumpers := []string{m.cfg.Ha.NodeId}
	if m.cfg.Ha.IsOrchestrator() {
		nodes, err := m.repo.GetHaNodes(ctx)
		if err != nil {
			slog.Warn("client stats: cannot load the nodes", "error", err)
			return
		}
		jumpers = nil
		for _, n := range nodes {
			jumpers = append(jumpers, n.NodeId)
		}
	}
	for _, l := range s.Links {
		if !slices.Contains(jumpers, l.Jumper) || !slices.Contains(statsTransports, l.Transport) {
			slog.Debug("client stats: dropped a report with an unknown jumper or transport")
			return
		}
	}
	peer, err := m.repo.GetPeer(ctx, id)
	if err != nil {
		slog.Warn("client stats: cannot load the peer", "error", err)
		return
	}
	asn := m.clientNetwork(peer, clientIp)
	os := s.Os
	if os != "windows" && os != "linux" {
		os = "other"
	}
	for _, l := range s.Links[:min(len(s.Links), maxLinks)] {
		m.stats.ObserveClientLink(os, asn, clampLink(l))
	}
	for _, move := range s.AutoMoves[:min(len(s.AutoMoves), maxSamples)] {
		if slices.Contains(statsTransports, move.From) && slices.Contains(statsTransports, move.To) {
			m.stats.ObserveClientAutoMove(os, asn, move)
		}
	}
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

func clampLink(l clientapi.LinkStats) clientapi.LinkStats {
	const maxMs, maxBps, maxSeconds = 10_000, 10e9, 7 * 24 * 3600
	clamp := func(v, highest float64) float64 { return min(max(v, 0), highest) }
	count := func(v int) int { return min(max(v, 0), maxSamples) }

	l.RttMs = slices.Clone(l.RttMs[:min(len(l.RttMs), maxSamples)])
	for i, ms := range l.RttMs {
		l.RttMs[i] = clamp(ms, maxMs)
	}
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
