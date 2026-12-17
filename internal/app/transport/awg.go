package transport

import (
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/h44z/wg-portal/internal/awg"
	"github.com/h44z/wg-portal/pkg/clientapi"
)

const (
	maxFlows      = 4096 // each holds a socket and two goroutine buffers
	maxFlowsPerIp = 256  // carrier-grade NAT puts many clients on one IP

	answerTimeout = 10 * time.Second // a flow whose initiation WireGuard did not accept
	idleTimeout   = 3 * time.Minute  // WireGuard drops a session's keys after 3 minutes, so the client starts over anyway

	// handshake initiations per client IP, as the kernel limits them (drivers/net/wireguard/ratelimiter.c)
	handshakeRate  = 20
	handshakeBurst = 5
	maxLimiters    = 16384
)

// awgListener is the jumper's AmneziaWG translator of one interface. A flow is one client address; only an initiation
// with a valid mac1 creates one.
// shortcut: one reader goroutine per interface, use SO_REUSEPORT readers if one core limits the throughput
type awgListener struct {
	m       *Manager
	profile *awg.Profile
	mac1    awg.Mac1
	wgPort  int
	conn    *net.UDPConn

	mu       sync.Mutex
	closed   bool
	flows    map[netip.AddrPort]*awgFlow
	perIp    map[netip.Prefix]int
	limiters map[netip.Prefix]*rate.Limiter // reader goroutine only
}

type awgFlow struct {
	client  netip.AddrPort
	wg      *net.UDPConn
	started time.Time
	last    atomic.Int64 // unix nanoseconds of the last packet, either way
	up      atomic.Bool  // WireGuard answered the handshake, so the client is a peer
}

func listenAwg(m *Manager, p *awg.Profile, mac1 awg.Mac1, port, wgPort int) (*awgListener, error) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: port})
	if err != nil {
		return nil, err
	}
	l := &awgListener{m: m, profile: p, mac1: mac1, wgPort: wgPort, conn: conn,
		flows: map[netip.AddrPort]*awgFlow{}, perIp: map[netip.Prefix]int{}, limiters: map[netip.Prefix]*rate.Limiter{}}
	go l.read()
	return l, nil
}

func (l *awgListener) Close() {
	l.conn.Close()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	for _, f := range l.flows {
		f.wg.Close()
	}
}

func (l *awgListener) read() {
	buf := make([]byte, awg.BufferSize)
	awg.ReadLoop(l.conn, buf, func(n int, from netip.AddrPort) {
		msg, t := l.profile.Decode(buf[:n])
		if t == 0 || t == awg.TypeInitiation && (!l.mac1.Verify(msg) || !l.allow(from.Addr())) {
			return
		}
		f := l.flow(from, t == awg.TypeInitiation)
		if f == nil {
			return
		}
		f.last.Store(time.Now().UnixNano())
		_, _ = f.wg.Write(msg) // lost, as any datagram can be
	})
}

// source is what the limits count: an IPv4 address or an IPv6 /64, as the kernel does.
func source(ip netip.Addr) netip.Prefix {
	bits := 32
	if ip.Is6() {
		bits = 64
	}
	p, _ := ip.WithZone("").Prefix(bits)
	return p
}

func (l *awgListener) allow(ip netip.Addr) bool {
	src := source(ip)
	lim, ok := l.limiters[src]
	if !ok {
		if len(l.limiters) >= maxLimiters { // only spoofed addresses get here, and those defeat the limit anyway
			clear(l.limiters)
		}
		lim = rate.NewLimiter(handshakeRate, handshakeBurst)
		l.limiters[src] = lim
	}
	return lim.Allow()
}

// flow returns the client's flow; with create it starts a missing one, unless a cap is reached. A full table gives up a
// flow that WireGuard has not answered: a real client's is answered at once, so a flood only displaces itself.
func (l *awgListener) flow(client netip.AddrPort, create bool) *awgFlow {
	l.mu.Lock()
	defer l.mu.Unlock()
	if f, ok := l.flows[client]; ok || !create || l.closed {
		return f
	}
	src := source(client.Addr())
	if len(l.flows) >= maxFlows {
		for _, f := range l.flows {
			if !f.up.Load() {
				l.remove(f)
				break
			}
		}
	}
	if len(l.flows) >= maxFlows || l.perIp[src] >= maxFlowsPerIp {
		slog.Debug("transport: too many awg flows, dropped a handshake", "client", client, "flows", len(l.flows))
		return nil
	}
	conn, err := l.m.dial(l.wgPort)
	if err != nil {
		slog.Warn("transport: cannot open a socket to WireGuard", "error", err)
		return nil
	}
	f := &awgFlow{client: client, wg: conn, started: time.Now()}
	l.flows[client] = f
	l.perIp[src]++
	go l.answer(f)
	return f
}

// remove ends a flow; the caller holds mu.
func (l *awgListener) remove(f *awgFlow) {
	f.wg.Close()
	if l.flows[f.client] != f { // already removed, the client may have a new one
		return
	}
	delete(l.flows, f.client)
	src := source(f.client.Addr())
	if l.perIp[src]--; l.perIp[src] == 0 {
		delete(l.perIp, src)
	}
}

// answer carries WireGuard's packets to the client until the flow expires or the listener closes.
func (l *awgListener) answer(f *awgFlow) {
	defer func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.remove(f)
	}()
	buf, out := make([]byte, awg.BufferSize), make([]byte, 0, 2*awg.BufferSize)
	for {
		_ = f.wg.SetReadDeadline(f.expires())
		for {
			n, err := f.wg.Read(buf)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			if err != nil { // the interface is down (connection refused): the flow expires unless it comes back
				time.Sleep(100 * time.Millisecond)
				continue
			}
			pkt, t := l.profile.Encode(out, buf[:n])
			if t == 0 {
				continue
			}
			if t == awg.TypeResponse && !f.up.Load() {
				l.m.register(f.wg, Session{Transport: clientapi.TransportAwg, Remote: f.client})
				f.up.Store(true)
			}
			f.last.Store(time.Now().UnixNano())
			_, _ = l.conn.WriteToUDPAddrPort(pkt, f.client)
		}
		if !time.Now().Before(f.expires()) {
			return
		}
	}
}

// expires is when the flow ends unless another packet passes.
func (f *awgFlow) expires() time.Time {
	if !f.up.Load() {
		return f.started.Add(answerTimeout)
	}
	return time.Unix(0, f.last.Load()).Add(idleTimeout)
}
