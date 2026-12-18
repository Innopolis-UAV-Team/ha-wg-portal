package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/h44z/wg-portal/internal/tlsws"
	"github.com/h44z/wg-portal/pkg/clientapi"
)

const (
	testHost = "www.example.com"
	testPath = "/0123456789abcdefghijkl"
)

// certFiles writes a self-signed certificate for testHost into the data directory and returns it as a trusted root.
func certFiles(t *testing.T, dataDir string) *x509.CertPool {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: testHost},
		DNSNames: []string{testHost}, NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	keyDer, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(dataDir, "tls"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, certFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, keyFile), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDer}), 0o600))
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return roots
}

func tlsJumper(t *testing.T, wgPort int) (*Manager, *tlsRoute, netip.AddrPort, *x509.CertPool) {
	m := NewManager(nil, "", t.TempDir())
	m.tlsHost = testHost
	roots := certFiles(t, m.dataDir)
	r, err := m.listenTls(clientapi.Transport{Kind: clientapi.TransportTls, Path: testPath}, wgPort) // port 0: any free one
	require.NoError(t, err)
	t.Cleanup(func() {
		if m.tls != nil {
			r.Close()
		}
	})
	return m, r, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(m.tls.addr.(*net.TCPAddr).Port)), roots
}

// TestTls: a stock WireGuard tunnel through both processors, also after the connection broke.
func TestTls(t *testing.T) {
	server, client := key(t), key(t)
	wg := stock(t, uapi(server, client.PublicKey(), clientIp, ""))
	var wgPort int
	_, err := fmt.Sscan(wg.value(t, "listen_port"), &wgPort)
	require.NoError(t, err)
	m, r, addr, roots := tlsJumper(t, wgPort)
	proc, err := tlsws.Dial(testHost, testPath, addr, roots)
	require.NoError(t, err)
	defer proc.Close()
	tunnel := stock(t, uapi(client, server.PublicKey(), serverIp, proc.Addr().String()))
	ping(t, tunnel, wg, clientIp, serverIp)
	ping(t, wg, tunnel, serverIp, clientIp)

	real := func() string {
		remote, transport := m.Resolve(wg.value(t, "endpoint"))
		assert.Equal(t, clientapi.TransportTls, transport)
		return remote
	}
	first := real()
	assert.Regexp(t, `^127\.0\.0\.1:\d+$`, first, "the client's real address")

	// the same WireGuard session goes on over a new connection
	m.tls.mu.Lock()
	require.Len(t, r.conns, 1)
	for ws := range r.conns {
		ws.Close()
	}
	m.tls.mu.Unlock()
	ping(t, tunnel, wg, clientIp, serverIp)
	ping(t, wg, tunnel, serverIp, clientIp)
	assert.NotEqual(t, first, real())

	s := m.tls
	r.Close()
	assert.Nil(t, m.tls, "the last route stops the server")
	require.Eventually(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.conns == 0 && len(s.perIp) == 0 },
		3*time.Second, 10*time.Millisecond)
	_, err = net.Dial("tcp", addr.String())
	assert.Error(t, err)
}

// TestDecoy: whoever does not know the path sees a web site, and nothing tells that there is more.
func TestDecoy(t *testing.T) {
	m, _, addr, roots := tlsJumper(t, 9)
	web := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: testHost}}}
	get := func(path string, header http.Header) (int, string) {
		req, err := http.NewRequest("GET", "https://"+addr.String()+path, nil)
		require.NoError(t, err)
		req.Header = header
		resp, err := web.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, string(body)
	}
	upgrade := http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Sec-Websocket-Version": {"13"},
		"Sec-Websocket-Key": {"dGhlIHNhbXBsZSBub25jZQ=="}}
	status, home := get("/", nil)
	assert.Equal(t, http.StatusOK, status)
	assert.Contains(t, home, "/img/snowball.jpg")
	status, _ = get("/img/snowball.jpg", nil)
	assert.Equal(t, http.StatusOK, status)
	_, missing := get("/nothing", nil)
	for path, header := range map[string]http.Header{"/nothing": nil, testPath: nil, "/wrong": upgrade, "/img/": nil} {
		status, body := get(path, header)
		assert.Equal(t, http.StatusNotFound, status, path)
		assert.Equal(t, missing, body, path)
	}
	status, _ = get("/", upgrade)
	assert.Equal(t, http.StatusOK, status)

	// a probe by IP, or with another name, gets the same certificate
	for _, name := range []string{"", "other.example.org"} {
		c, err := tls.Dial("tcp", addr.String(), &tls.Config{ServerName: name, InsecureSkipVerify: true})
		require.NoError(t, err)
		assert.Equal(t, testHost, c.ConnectionState().PeerCertificates[0].Subject.CommonName)
		c.Close()
	}

	// renewed certificate files count at once, and an admin's own site replaces the cats
	old := roots
	roots = certFiles(t, m.dataDir)
	for pool, ok := range map[*x509.CertPool]bool{old: false, roots: true} {
		c, err := tls.Dial("tcp", addr.String(), &tls.Config{ServerName: testHost, RootCAs: pool})
		assert.Equal(t, ok, err == nil, err)
		if err == nil {
			c.Close()
		}
	}
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "index.html"), []byte("my own"), 0o600))
	rec := &recorder{header: http.Header{}}
	req, _ := http.NewRequest("GET", "/", nil)
	website(dir).ServeHTTP(rec, req)
	assert.Equal(t, "my own", string(rec.body))
}

type recorder struct {
	header http.Header
	body   []byte
}

func (r *recorder) Header() http.Header         { return r.header }
func (r *recorder) WriteHeader(int)             {}
func (r *recorder) Write(b []byte) (int, error) { r.body = append(r.body, b...); return len(b), nil }

// TestTlsLimits: connections per client are limited, and a new server name needs a name.
func TestTlsLimits(t *testing.T) {
	m, _, addr, roots := tlsJumper(t, 9)
	src := source(addr.Addr())
	for range maxFlowsPerIp - 1 {
		require.True(t, m.tls.acquire(src))
	}
	d := websocket.Dialer{NetDialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: testHost}}).DialContext(ctx, "tcp", addr.String())
	}}
	ws, _, err := d.Dial("wss://"+testHost+testPath, nil)
	require.NoError(t, err)
	_, resp, err := d.Dial("wss://"+testHost+testPath, nil)
	require.Error(t, err)
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.True(t, m.tls.acquire(source(netip.MustParseAddr("203.0.113.1"))), "other clients are not affected")
	ws.Close()
	require.Eventually(t, func() bool { return m.tls.acquire(src) }, 3*time.Second, 10*time.Millisecond)

	_, err = NewManager(nil, "", "").listenTls(clientapi.Transport{Kind: clientapi.TransportTls, Path: testPath}, 9)
	assert.ErrorContains(t, err, "no TLS host name")
}

// TestExitRoute: <path>/x<n> reaches wgx<n> behind the route of <path>; nothing else does.
func TestExitRoute(t *testing.T) {
	r := &tlsRoute{path: "/secret", wgPort: 51820}
	s := &tlsServer{routes: map[string]*tlsRoute{"/secret": r}}
	for path, want := range map[string]int{"/secret": 51820, "/secret/x1": 51901, "/secret/x63": 51963,
		"/secret/x0": 0, "/secret/x64": 0, "/secret/x01": 0, "/secret/x": 0, "/secret/y1": 0, "/other/x1": 0,
		"/x1": 0, "/secret/x1/x2": 0, "": 0} {
		got, port := s.route(path)
		if port != want || (want != 0) != (got == r) {
			t.Errorf("%q: port %d, want %d", path, port, want)
		}
	}
}
