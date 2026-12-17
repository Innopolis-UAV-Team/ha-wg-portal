// Package transport runs a jumper's disguised listeners and hands their plain WireGuard datagrams to the server
// interfaces on localhost, see docs/design/transports.md.
package transport

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/h44z/wg-portal/internal/awg"
	"github.com/h44z/wg-portal/internal/domain"
	"github.com/h44z/wg-portal/pkg/clientapi"
)

type Repo interface {
	GetAllInterfaces(ctx context.Context) ([]domain.Interface, error)
	GetHaNode(ctx context.Context, id string) (*domain.HaNode, error)
}

// Manager keeps one listener per transport of every enabled server interface, and the session registry: which client
// is behind which loopback address.
type Manager struct {
	repo      Repo
	nodeId    string
	dataDir   string              // ha.data_dir: the web site and the certificates of the tls transport
	listeners map[string]listener // by everything the listener depends on; Run only
	tlsHost   string              // this node's name for the tls transport; Run only
	tls       *tlsServer          // shared by the interfaces, nil without any; Run only
	next      atomic.Uint32       // the last loopback address handed out

	mu       sync.Mutex
	limiters map[netip.Prefix]*rate.Limiter // handshakes per client

	// shortcut: entries stay after a flow ends, so a disconnected peer keeps its last real endpoint (addresses are never
	// reused); about 100 bytes per authenticated flow until the node restarts, expire them if that ever shows
	sessions sync.Map // netip.AddrPort -> Session
}

type listener interface{ Close() }

// Session is the client behind a loopback address.
type Session struct {
	Transport string
	Remote    netip.AddrPort
}

func NewManager(repo Repo, nodeId, dataDir string) *Manager {
	m := &Manager{repo: repo, nodeId: nodeId, dataDir: dataDir, listeners: map[string]listener{},
		limiters: map[netip.Prefix]*rate.Limiter{}}
	m.next.Store(rand.Uint32())
	return m
}

// Run applies the interfaces' transport settings every interval until ctx is done.
func (m *Manager) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if interfaces, err := m.repo.GetAllInterfaces(ctx); err != nil {
			slog.Warn("transport: cannot load the interfaces, keeping the current listeners", "error", err)
		} else if node, err := m.repo.GetHaNode(ctx, m.nodeId); err != nil {
			slog.Warn("transport: cannot load this node, keeping the current listeners", "error", err)
		} else {
			m.tlsHost = node.EffectiveTlsHost()
			m.apply(interfaces)
		}
		select {
		case <-ctx.Done():
			m.apply(nil)
			return
		case <-ticker.C:
		}
	}
}

// apply starts the missing listeners and stops the others. A changed setting is a new listener.
func (m *Manager) apply(interfaces []domain.Interface) {
	type want struct {
		iface domain.Interface
		t     clientapi.Transport
	}
	wanted := map[string]want{}
	for _, iface := range interfaces {
		if iface.Type != domain.InterfaceTypeServer || iface.IsDisabled() {
			continue
		}
		for _, t := range iface.Transports {
			key := fmt.Sprint(iface.Identifier, iface.PublicKey, iface.ListenPort, t)
			if t.Kind == clientapi.TransportTls {
				key += m.tlsHost
			}
			wanted[key] = want{iface, t}
		}
	}
	for key, l := range m.listeners { // first, a new listener may need the port
		if _, ok := wanted[key]; !ok {
			l.Close()
			delete(m.listeners, key)
		}
	}
	for key, w := range wanted {
		if _, ok := m.listeners[key]; ok {
			continue
		}
		l, err := m.listen(w.iface, w.t)
		if err != nil {
			slog.Error("transport: cannot start the listener", "interface", w.iface.Identifier, "transport", w.t.Kind,
				"port", w.t.Port, "error", err)
			continue
		}
		slog.Info("transport: listening", "interface", w.iface.Identifier, "transport", w.t.Kind, "port", w.t.Port)
		m.listeners[key] = l
	}
}

func (m *Manager) listen(iface domain.Interface, t clientapi.Transport) (listener, error) {
	if t.Kind == clientapi.TransportTls {
		return m.listenTls(t, iface.ListenPort)
	}
	if t.Kind != clientapi.TransportAwg {
		return nil, fmt.Errorf("unknown transport %q", t.Kind)
	}
	profile, err := awg.Parse(t.Awg)
	if err != nil {
		return nil, err
	}
	pub, err := base64.StdEncoding.DecodeString(iface.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	return listenAwg(m, profile, awg.NewMac1(pub), t.Port, iface.ListenPort)
}

// dial opens a socket to the WireGuard interface listening on port, from a loopback address of its own (127.64.0.0/10):
// the kernel rate-limits handshakes per source IP, and a reused address would give an old peer a new client's IP.
func (m *Manager) dial(port int) (*net.UDPConn, error) {
	n := m.next.Add(1)
	local := net.IPv4(127, 64|byte(n>>16)&0x3f, byte(n>>8), byte(n))
	return net.DialUDP("udp4", &net.UDPAddr{IP: local}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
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

// allow limits the handshake initiations of a client address.
func (m *Manager) allow(ip netip.Addr) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	src := source(ip)
	lim, ok := m.limiters[src]
	if !ok {
		if len(m.limiters) >= maxLimiters { // only spoofed addresses get here, and those defeat the limit anyway
			clear(m.limiters)
		}
		lim = rate.NewLimiter(handshakeRate, handshakeBurst)
		m.limiters[src] = lim
	}
	return lim.Allow()
}

// register records the client behind the socket from dial.
func (m *Manager) register(conn *net.UDPConn, s Session) {
	local := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	m.sessions.Store(local, s)
	slog.Info(fmt.Sprintf("transport session %s %s -> %s", s.Transport, s.Remote, local))
}

// Resolve returns the client's real address and its transport for a peer endpoint the kernel reports. A loopback
// endpoint without a session (the node restarted) comes back unchanged, with no transport.
func (m *Manager) Resolve(endpoint string) (remote, transport string) {
	if !strings.HasPrefix(endpoint, "127.") {
		return endpoint, clientapi.TransportPlain
	}
	if ap, err := netip.ParseAddrPort(endpoint); err == nil {
		if s, ok := m.sessions.Load(ap); ok {
			return s.(Session).Remote.String(), s.(Session).Transport
		}
	}
	return endpoint, ""
}
