package routelist

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	upstreamTimeout = 2 * time.Second
	upstreamRetry   = 10 * time.Second // short: until then all queries go to the next upstream, which has no internal names
	minDnsTimeout   = 10 * 60          // programs reuse an address after its record expired
	maxDnsTimeout   = 24 * 60 * 60
)

// Matcher maps list domains to their kind.
type Matcher map[string]Kind

// Match returns the kind of name, or of its closest listed parent domain.
func (m Matcher) Match(name string) (Kind, bool) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for {
		if kind, ok := m[name]; ok {
			return kind, true
		}
		_, parent, found := strings.Cut(name, ".")
		if !found {
			return "", false
		}
		name = parent
	}
}

// Hit is a learned address and for how many seconds it is valid.
type Hit struct {
	Addr    netip.Addr
	Timeout uint32
}

// Answer returns the kind of a DNS response and its A/AAAA addresses: that of the question name or any owner name in
// the answer (CNAME chain) which matches a list domain. Blackhole wins. "" if none matches.
func Answer(msg []byte, m Matcher) (Kind, []Hit) {
	if len(m) == 0 {
		return "", nil
	}
	var p dnsmessage.Parser
	header, err := p.Start(msg)
	if err != nil || !header.Response || header.RCode != dnsmessage.RCodeSuccess {
		return "", nil
	}
	var kind Kind
	see := func(name dnsmessage.Name) {
		if k, ok := m.Match(name.String()); ok && (kind == "" || k == Blackhole) {
			kind = k
		}
	}
	questions, err := p.AllQuestions()
	if err != nil {
		return "", nil
	}
	for _, q := range questions {
		see(q.Name)
	}
	var hits []Hit
	for {
		h, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return kind, nil // a broken answer keeps the kind of its names: a blackholed one stays refused
		}
		see(h.Name)
		timeout := min(max(h.TTL, minDnsTimeout), maxDnsTimeout)
		switch h.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return kind, nil
			}
			hits = append(hits, Hit{Addr: netip.AddrFrom4(r.A), Timeout: timeout})
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return kind, nil
			}
			hits = append(hits, Hit{Addr: netip.AddrFrom16(r.AAAA), Timeout: timeout})
		case dnsmessage.TypeCNAME: // the target may have no record of its own in the answer
			r, err := p.CNAMEResource()
			if err != nil {
				return kind, nil
			}
			see(r.CNAME)
		default:
			if err := p.SkipAnswer(); err != nil {
				return kind, nil
			}
		}
	}
	if kind == "" {
		return "", nil
	}
	return kind, hits
}

// Empty returns resp without its records: the name exists, but not with this type. nil (no answer) if it cannot be read.
func Empty(resp []byte) []byte {
	return questionOnly(resp, func(h *dnsmessage.Header) { h.RCode = dnsmessage.RCodeSuccess })
}

// questionOnly returns the header, changed by mod, and the question of resp, or nil.
func questionOnly(resp []byte, mod func(h *dnsmessage.Header)) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil {
		return nil
	}
	questions, err := p.AllQuestions()
	if err != nil {
		return nil
	}
	mod(&h)
	out, err := (&dnsmessage.Message{Header: h, Questions: questions}).Pack()
	if err != nil {
		return nil
	}
	return out
}

// Forwarder answers queries on the tunnel addresses (UDP and TCP port 53) from the upstreams, tried in order. Each
// answer goes through a function first, which may replace it.
type Forwarder struct {
	OnlyThisHost bool // refuse everybody else: a client's tunnel address is open to the whole VPN

	answer    func(resp []byte) []byte
	upstreams atomic.Pointer[[]string]
	failed    sync.Map // upstream -> time.Time until which it is tried last
	answered  sync.Map // upstream -> time.Time of its last answer

	mu        sync.Mutex
	listeners map[netip.Addr]*dnsListener
}

type dnsListener struct {
	udp net.PacketConn
	tcp net.Listener
}

func (l *dnsListener) close() {
	_ = l.udp.Close()
	_ = l.tcp.Close()
}

func NewForwarder(answer func(resp []byte) []byte) *Forwarder {
	return &Forwarder{answer: answer, listeners: map[netip.Addr]*dnsListener{}}
}

// Sync listens on addrs and stops listening elsewhere. Addresses that cannot be bound yet (the interface
// does not exist yet) are retried on the next call.
func (f *Forwarder) Sync(addrs []netip.Addr, upstreams []string) {
	f.upstreams.Store(&upstreams)
	f.mu.Lock()
	defer f.mu.Unlock()

	want := map[netip.Addr]bool{}
	for _, a := range addrs {
		want[a] = true
		if _, ok := f.listeners[a]; ok {
			continue
		}
		l, err := listenDns(a)
		if err != nil {
			slog.Debug("routing: dns forwarder cannot listen yet, retrying later", "addr", a, "error", err)
			continue
		}
		f.listeners[a] = l
		go f.serveUdp(l.udp)
		go f.serveTcp(l.tcp)
		slog.Info("routing: dns forwarder listening", "addr", a)
	}
	for a, l := range f.listeners {
		if !want[a] {
			l.close()
			delete(f.listeners, a)
			slog.Info("routing: dns forwarder stopped", "addr", a)
		}
	}
}

// Listening reports whether the forwarder answers on a.
func (f *Forwarder) Listening(a netip.Addr) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.listeners[a] != nil
}

func listenDns(a netip.Addr) (*dnsListener, error) {
	addr := netip.AddrPortFrom(a, 53).String()
	udp, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}
	tcp, err := net.Listen("tcp", addr)
	if err != nil {
		_ = udp.Close()
		return nil, err
	}
	return &dnsListener{udp: udp, tcp: tcp}, nil
}

func (f *Forwarder) serveUdp(conn net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, client, err := conn.ReadFrom(buf)
		if err != nil {
			return // closed
		}
		if !f.allowed(conn.LocalAddr(), client) {
			continue
		}
		query := append([]byte(nil), buf[:n]...)
		// shortcut: one goroutine per query and no rate limit, peers are trusted; add a worker pool if abused
		go func() {
			if resp := f.forward(query, "udp"); resp != nil {
				_, _ = conn.WriteTo(fitUdp(query, resp), client)
			}
		}()
	}
}

// allowed: this host asks its own address from that same address.
func (f *Forwarder) allowed(own, client net.Addr) bool {
	a, err := netip.ParseAddrPort(own.String())
	b, err2 := netip.ParseAddrPort(client.String())
	return !f.OnlyThisHost || err == nil && err2 == nil && a.Addr() == b.Addr()
}

func (f *Forwarder) serveTcp(l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return // closed
		}
		go func() {
			defer conn.Close()
			if !f.allowed(conn.LocalAddr(), conn.RemoteAddr()) {
				return
			}
			for {
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				query, err := readTcpMsg(conn)
				if err != nil {
					return
				}
				resp := f.forward(query, "tcp")
				if resp == nil || writeTcpMsg(conn, resp) != nil {
					return
				}
			}
		}()
	}
}

// forward tries the upstreams in order and returns the first answer, or nil if all failed. An upstream that failed
// in the last upstreamRetry goes last, so an unreachable one does not cost every query the timeout. One that answered
// something else in that time is not unreachable, the Pi-hole only waited for one slow external name: it stays first,
// as only the Pi-hole knows the internal names.
func (f *Forwarder) forward(query []byte, network string) []byte {
	upstreams := *f.upstreams.Load()
	now := time.Now()
	for _, failedPass := range []bool{false, true} {
		for _, upstream := range upstreams {
			until, failed := f.failed.Load(upstream)
			if (failed && now.Before(until.(time.Time))) != failedPass {
				continue
			}
			resp, err := Exchange(query, network, upstream)
			if err != nil {
				if at, ok := f.answered.Load(upstream); ok && time.Since(at.(time.Time)) < upstreamRetry {
					slog.Debug("routing: dns upstream failed for one query", "upstream", upstream, "error", err)
					continue
				}
				if _, was := f.failed.Swap(upstream, time.Now().Add(upstreamRetry)); !was {
					slog.Warn("routing: dns upstream failed, using the next one", "upstream", upstream, "error", err)
				}
				continue
			}
			f.answered.Store(upstream, time.Now())
			if _, was := f.failed.LoadAndDelete(upstream); was {
				slog.Info("routing: dns upstream answers again", "upstream", upstream)
			}
			return f.answer(resp)
		}
	}
	return nil
}

// fitUdp returns resp if it fits the size the query allows over UDP (512 bytes, or its EDNS size), otherwise its
// header and question with TC set, so the client asks again over TCP. A DNS over HTTPS upstream never truncates.
func fitUdp(query, resp []byte) []byte {
	var q dnsmessage.Message
	if len(resp) <= 512 || q.Unpack(query) != nil {
		return resp
	}
	limit := 512
	for _, a := range q.Additionals {
		if a.Header.Type == dnsmessage.TypeOPT {
			limit = max(limit, int(a.Header.Class)) // the OPT record's class is the client's UDP payload size
		}
	}
	if len(resp) <= limit {
		return resp
	}
	if short := questionOnly(resp, func(h *dnsmessage.Header) { h.Truncated = true }); short != nil {
		return short
	}
	return resp
}

var dohClient = &http.Client{Timeout: upstreamTimeout} // shared: keeps the TLS connection to the upstream open

// Exchange sends the query to the upstream: host:port over the network (udp or tcp), or a DNS over HTTPS URL.
func Exchange(query []byte, network, upstream string) ([]byte, error) {
	if strings.Contains(upstream, "://") {
		resp, err := dohClient.Post(upstream, "application/dns-message", bytes.NewReader(query))
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK { // the body says why, e.g. "not a cluster node" from the coordinator
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
			return nil, fmt.Errorf("doh upstream: %s: %s", resp.Status, strings.TrimSpace(string(body)))
		}
		return io.ReadAll(io.LimitReader(resp.Body, 65535))
	}
	conn, err := net.DialTimeout(network, upstream, upstreamTimeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(upstreamTimeout))
	if network == "tcp" {
		if err := writeTcpMsg(conn, query); err != nil {
			return nil, err
		}
		return readTcpMsg(conn)
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func readTcpMsg(r io.Reader) ([]byte, error) {
	var size uint16
	if err := binary.Read(r, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	msg := make([]byte, size)
	_, err := io.ReadFull(r, msg)
	return msg, err
}

func writeTcpMsg(w io.Writer, msg []byte) error {
	_, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...))
	return err
}

// NormalizeUpstream validates host[:port], adding the default port 53, or a DNS over HTTPS URL.
func NormalizeUpstream(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}
	if u, err := url.Parse(s); err == nil && (u.Scheme == "https" || u.Scheme == "http") {
		if u.Host == "" || strings.Contains(s, ",") { // the upstreams are stored comma separated
			return "", false
		}
		return s, true
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		p, err := net.LookupPort("udp", port)
		if host == "" || err != nil || p == 0 {
			return "", false
		}
		return net.JoinHostPort(host, port), true
	}
	if strings.ContainsAny(s, "[]/ ") {
		return "", false
	}
	return net.JoinHostPort(s, "53"), true // plain host or bare IPv6
}
