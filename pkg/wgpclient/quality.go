package wgpclient

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"time"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

// StatsDisclaimer is what a user reads before turning the statistics on.
const StatsDisclaimer = `When this is on, every 30 seconds the app sends connection quality figures to your VPN server: ping times, packet loss, how long connections last, how fast they were and how much data each carried in total, which VPN node and connection method was used, and your operating system. It never sends what you browse, which sites or apps you use, or how much traffic each of them used.

Your server looks up which internet provider (network number, "ASN") the report came from, to tell which networks interfere with the VPN, and keeps only that provider's name in these statistics, never your IP address. A provider appears by name only once at least 5 users have reported from it; until then it counts as "other". If you are the only user on a small network, your reports can still be told apart from others'. Turn this off if that matters to you.

To count users per provider, the server remembers for 24 hours, in memory only, which provider you reported from. It does not store your figures with your name.`

const (
	sleepGap     = time.Minute // no ping for this long: the host slept, the figures around it say nothing
	minPeakBytes = 1 << 20     // less traffic in a window: its peak shows the demand, not the network
)

type pathKey struct{ jumper, transport string }

func (c *client) path() pathKey { return pathKey{c.jumper.NodeId, c.via.Kind} }

type linkWindow struct {
	clientapi.LinkStats
	bytes uint64
}

// quality collects the window between two polls for clientapi.Stats. Only the Run goroutine uses it.
type quality struct {
	links map[pathKey]*linkWindow
	moves []clientapi.AutoMove

	// the current session
	key     pathKey   // as of the last ping
	pinged  time.Time // the last ping; zero before the first
	upSince time.Time // the first answered ping; zero before
	bytes   uint64
	rx, tx  uint64 // the counters at readAt
	readAt  time.Time
}

func (q *quality) link(k pathKey) *linkWindow {
	if q.links == nil {
		q.links = map[pathKey]*linkWindow{}
	}
	l := q.links[k]
	if l == nil {
		l = &linkWindow{LinkStats: clientapi.LinkStats{Jumper: k.jumper, Transport: k.transport}}
		q.links[k] = l
	}
	return l
}

// ping records a health ping of the jumper.
func (q *quality) ping(now time.Time, k pathKey, rtt time.Duration, ok bool, tun Tunnel) {
	now = now.Round(0) // wall clock: the monotonic one may stand still while the host sleeps
	if !q.pinged.IsZero() && now.Sub(q.pinged) > sleepGap {
		*q = quality{}
	}
	q.key, q.pinged = k, now
	if q.upSince.IsZero() {
		if ok { // its RTT includes the handshake
			q.upSince = now
			q.link(k).Connects++
			q.traffic(now, tun)
		}
		return
	}
	l := q.link(k)
	l.PingsSent++
	if !ok {
		l.PingsLost++
		return
	}
	l.RttMs = append(l.RttMs, float64(rtt)/float64(time.Millisecond))
	q.traffic(now, tun)
}

func (q *quality) traffic(now time.Time, tun Tunnel) {
	rx, tx, err := tun.Traffic()
	if err != nil {
		return
	}
	if q.readAt.IsZero() {
		q.rx, q.tx, q.readAt = rx, tx, now
		return
	}
	if rx < q.rx || tx < q.tx { // the peer was replaced: the counters started again
		q.rx, q.tx = 0, 0
	}
	dRx, dTx, s := rx-q.rx, tx-q.tx, now.Sub(q.readAt).Seconds()
	q.rx, q.tx, q.readAt = rx, tx, now
	q.bytes += dRx + dTx
	if s <= 0 {
		return
	}
	l := q.link(q.key)
	l.bytes += dRx + dTx
	l.PeakRxBps = max(l.PeakRxBps, float64(dRx)*8/s)
	l.PeakTxBps = max(l.PeakTxBps, float64(dTx)*8/s)
}

// left ends the current session, if there is one. One that never answered counts as a failed connect, but only if the
// client gave it up for that (SessionPing).
func (q *quality) left(now time.Time, reason string) {
	switch {
	case q.pinged.IsZero():
	case !q.upSince.IsZero():
		l := q.link(q.key)
		l.Sessions = append(l.Sessions, clientapi.SessionStats{Seconds: now.Round(0).Sub(q.upSince).Seconds(),
			Bytes: float64(q.bytes), Reason: reason})
	case reason == clientapi.SessionPing:
		q.link(q.key).ConnectsFailed++
	}
	*q = quality{links: q.links, moves: q.moves}
}

func (q *quality) moved(from, to string) {
	if from != to {
		q.moves = append(q.moves, clientapi.AutoMove{From: from, To: to})
	}
}

// take returns the window and starts a new one.
func (q *quality) take() *clientapi.Stats {
	s := &clientapi.Stats{Os: runtime.GOOS, AutoMoves: q.moves}
	for k, l := range q.links {
		if k.jumper == "" { // the config's endpoint, before the coordinator said whose it is
			continue
		}
		if l.bytes < minPeakBytes {
			l.PeakRxBps, l.PeakTxBps = 0, 0
		}
		s.Links = append(s.Links, l.LinkStats)
	}
	q.links, q.moves = nil, nil
	return s
}

// controlAddr is the TCP listener of the current jumper, invalid if it has none.
func (c *client) controlAddr() netip.AddrPort {
	if c.resp == nil || c.jumper.TlsHost == "" || !c.addr.IsValid() {
		return netip.AddrPort{}
	}
	for _, t := range c.resp.Transports {
		if t.Kind == clientapi.TransportTls && t.Port > 0 && t.Port < 65536 {
			return netip.AddrPortFrom(c.addr.Addr(), uint16(t.Port))
		}
	}
	return netip.AddrPort{}
}

// measureControl times a TCP connect to the jumper beside the tunnel, one round trip like a ping: what the path does
// without the VPN, also while the tunnel does not come up. No TLS follows, so the jumper's TLS name does not show up on the network every 30 s.
func measureControl(ctx context.Context, s *clientapi.Stats, k pathKey, addr netip.AddrPort) {
	if s == nil || k.jumper == "" || !addr.IsValid() {
		return
	}
	i := slices.IndexFunc(s.Links, func(l clientapi.LinkStats) bool { return l.Jumper == k.jumper && l.Transport == k.transport })
	if i < 0 {
		i = len(s.Links)
		s.Links = append(s.Links, clientapi.LinkStats{Jumper: k.jumper, Transport: k.transport})
	}
	start := time.Now()
	conn, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", addr.String())
	if err != nil {
		s.Links[i].ControlFailed = true
		return
	}
	s.Links[i].ControlMs = float64(time.Since(start)) / float64(time.Millisecond)
	_ = conn.Close()
}
