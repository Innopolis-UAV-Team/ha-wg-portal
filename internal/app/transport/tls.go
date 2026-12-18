package transport

import (
	"crypto/tls"
	"embed"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/h44z/wg-portal/internal/awg"
	"github.com/h44z/wg-portal/internal/domain"
	"github.com/h44z/wg-portal/internal/tlsws"
	"github.com/h44z/wg-portal/pkg/clientapi"
)

// below the node's data directory
const (
	siteDir  = "www"          // an admin's own site, instead of the built-in one
	certFile = "tls/cert.pem" // an admin's own certificate, instead of one from Let's Encrypt
	keyFile  = "tls/key.pem"
	acmeDir  = "acme"
)

//go:embed www
var builtinSite embed.FS

// tlsServer is the jumper's web server for the tls transport of all interfaces. Who knows the secret path of an
// interface gets a WebSocket to it, everybody else an ordinary web site.
// shortcut: only the tunnels are limited per client, not plain web connections (they time out), add that if one floods us
type tlsServer struct {
	m    *Manager
	srv  *http.Server
	addr net.Addr
	site http.Handler

	mu     sync.Mutex
	routes map[string]*tlsRoute // by path
	conns  int
	perIp  map[netip.Prefix]int
}

// tlsRoute is the transport of one interface.
type tlsRoute struct {
	s      *tlsServer
	path   string
	wgPort int
	conns  map[*websocket.Conn]struct{} // guarded by s.mu; nil once closed
}

// listenTls adds a route, and starts the server with the first one. Like Close, it is for the goroutine of Run only.
func (m *Manager) listenTls(t clientapi.Transport, wgPort int) (*tlsRoute, error) {
	if m.tlsHost == "" {
		return nil, errors.New("this node has no TLS host name, set one on the HA page")
	}
	if m.tls == nil {
		l, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(t.Port)))
		if err != nil {
			return nil, err
		}
		s := &tlsServer{m: m, addr: l.Addr(), site: website(filepath.Join(m.dataDir, siteDir)),
			routes: map[string]*tlsRoute{}, perIp: map[netip.Prefix]int{}}
		s.srv = &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
			WriteTimeout: time.Minute, IdleTimeout: time.Minute, MaxHeaderBytes: 1 << 14,
			ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug), // scanners fail handshakes all day
			// only HTTP/1.1, which WebSocket needs
			TLSConfig: &tls.Config{NextProtos: []string{"http/1.1", acme.ALPNProto},
				GetCertificate: certificate(m.dataDir, m.tlsHost)}}
		go func() { _ = s.srv.ServeTLS(l, "", "") }() // until Close
		m.tls = s
	}
	r := &tlsRoute{s: m.tls, path: t.Path, wgPort: wgPort, conns: map[*websocket.Conn]struct{}{}}
	m.tls.mu.Lock()
	defer m.tls.mu.Unlock()
	m.tls.routes[t.Path] = r
	return r, nil
}

func (r *tlsRoute) Close() {
	r.s.mu.Lock()
	for ws := range r.conns {
		ws.Close()
	}
	r.conns = nil
	delete(r.s.routes, r.path)
	last := len(r.s.routes) == 0
	r.s.mu.Unlock()
	if last {
		r.s.srv.Close()
		r.s.m.tls = nil
	}
}

// certificate is the admin's one, read at every handshake so a renewed file just works, else one from Let's Encrypt. Any
// name, or none (a probe by IP), gets it, as from an ordinary web server.
func certificate(dataDir, host string) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	issuer := autocert.Manager{Prompt: autocert.AcceptTOS, Cache: autocert.DirCache(filepath.Join(dataDir, acmeDir))}
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		certPath := filepath.Join(dataDir, certFile)
		if _, err := os.Stat(certPath); err == nil {
			cert, err := tls.LoadX509KeyPair(certPath, filepath.Join(dataDir, keyFile))
			if err != nil {
				slog.Error("transport: cannot use the TLS certificate file", "file", certPath, "error", err)
			}
			return &cert, err
		}
		h := *hello
		h.ServerName = host
		cert, err := issuer.GetCertificate(&h)
		if err != nil {
			slog.Warn("transport: no TLS certificate from Let's Encrypt", "host", host, "error", err)
		}
		return cert, err
	}
}

// website serves the files in dir, or the built-in site if it has no index.html. Unlike http.FileServer alone it lists
// no directories and has a 404 page of its own.
func website(dir string) http.Handler {
	files, _ := fs.Sub(builtinSite, "www")
	if _, err := os.Stat(filepath.Join(dir, "index.html")); err == nil {
		files = os.DirFS(dir)
	}
	static := http.FileServerFS(files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := path.Clean("/" + r.URL.Path)[1:]
		if name == "" {
			name = "."
		}
		info, err := fs.Stat(files, name)
		if err == nil && info.IsDir() {
			_, err = fs.Stat(files, path.Join(name, "index.html"))
		}
		if err != nil {
			page, _ := fs.ReadFile(files, "404.html")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write(page)
			return
		}
		static.ServeHTTP(w, r)
	})
}

func (s *tlsServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	route, wgPort := s.route(r.URL.Path)
	if route != nil && websocket.IsWebSocketUpgrade(r) {
		route.serve(w, r, wgPort)
		return
	}
	s.site.ServeHTTP(w, r)
}

// route finds the route of path and the WireGuard port behind it: the interface's, or for <route path>/x<n> that of
// exit n's wgx<n> (docs/design/exit-transports.md). Only the exit's key completes a handshake there.
func (s *tlsServer) route(path string) (*tlsRoute, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if route := s.routes[path]; route != nil {
		return route, route.wgPort
	}
	i := strings.LastIndex(path, "/")
	if i <= 0 {
		return nil, 0
	}
	slot, ok := strings.CutPrefix(path[i+1:], "x")
	n, err := strconv.Atoi(slot)
	if route := s.routes[path[:i]]; route != nil && ok && err == nil && n >= 1 && n <= domain.MaxExitSlot &&
		strconv.Itoa(n) == slot { // one spelling per slot
		return route, domain.ExitPortBase + n
	}
	return nil, 0
}

// serve carries one client's datagrams to WireGuard and back, until either side closes or the client is silent.
func (r *tlsRoute) serve(w http.ResponseWriter, req *http.Request, wgPort int) {
	s := r.s
	remote, err := netip.ParseAddrPort(req.RemoteAddr)
	if err != nil {
		return
	}
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	if !s.acquire(source(remote.Addr())) {
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	defer s.release(source(remote.Addr()))
	wg, err := s.m.dial(wgPort)
	if err != nil {
		slog.Warn("transport: cannot open a socket to WireGuard", "error", err)
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	defer wg.Close()
	ws, err := (&websocket.Upgrader{}).Upgrade(w, req, nil)
	if err != nil {
		return
	}
	defer ws.Close()
	ws.SetReadLimit(tlsws.BufferSize - 1)
	if !r.add(ws) {
		return
	}
	defer r.remove(ws)

	go func() {
		defer ws.Close()
		s.answer(ws, wg, remote)
	}()
	buf := make([]byte, tlsws.BufferSize)
	for {
		_ = ws.SetReadDeadline(time.Now().Add(idleTimeout))
		n, err := tlsws.Read(ws, buf)
		if err != nil {
			return
		}
		if n == 0 || buf[0] == awg.TypeInitiation && !s.m.allow(remote.Addr()) {
			continue
		}
		_, _ = wg.Write(buf[:n]) // lost, as any datagram can be
	}
}

// answer carries WireGuard's packets to the client until the connection ends.
func (s *tlsServer) answer(ws *websocket.Conn, wg *net.UDPConn, remote netip.AddrPort) {
	buf, known := make([]byte, tlsws.BufferSize), false
	for {
		n, err := wg.Read(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil { // the interface is down (connection refused): it may come back
			time.Sleep(100 * time.Millisecond)
			continue
		}
		// WireGuard sends anything but a cookie only to a peer, also when an old session moved to this connection
		if n > 0 && buf[0] != awg.TypeCookie && !known {
			s.m.register(wg, Session{Transport: clientapi.TransportTls, Remote: remote})
			known = true
		}
		if tlsws.Write(ws, buf[:n]) != nil {
			return
		}
	}
}

func (s *tlsServer) acquire(src netip.Prefix) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns >= maxFlows || s.perIp[src] >= maxFlowsPerIp {
		slog.Debug("transport: too many tls connections, refused one", "client", src, "connections", s.conns)
		return false
	}
	s.conns++
	s.perIp[src]++
	return true
}

func (s *tlsServer) release(src netip.Prefix) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conns--
	if s.perIp[src]--; s.perIp[src] == 0 {
		delete(s.perIp, src)
	}
}

func (r *tlsRoute) add(ws *websocket.Conn) bool {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	if r.conns == nil {
		return false
	}
	r.conns[ws] = struct{}{}
	return true
}

func (r *tlsRoute) remove(ws *websocket.Conn) {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	delete(r.conns, ws)
}
