package wgpclient

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

// fakeCoordinator verifies requests and signs answers like the real endpoint, with a clock skewed by skew.
func fakeCoordinator(t *testing.T, coordPriv, clientPub string, skew time.Duration, forge bool) *httptest.Server {
	k, err := clientapi.DeriveKey(coordPriv, clientPub)
	require.NoError(t, err)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := time.Now().Add(skew)
		body, _ := io.ReadAll(r.Body)
		auth, err := clientapi.ParseAuthorization(r.Header.Get("Authorization"))
		require.NoError(t, err)
		assert.Equal(t, clientPub, auth.Peer)
		code, out := http.StatusOK, []byte(`{"Mode":"client","AssignedExit":"`+r.Method+`"}`)
		switch err := clientapi.VerifyRequest(k, auth, r.Method, r.URL.Path, body, now); err {
		case nil:
		case clientapi.ErrStale:
			code, out = http.StatusUnauthorized, []byte(`{"Message":"stale timestamp"}`)
		default:
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		signWith := k
		if forge {
			signWith = []byte("not the key")
		}
		w.Header().Set(clientapi.HeaderResponseSig, clientapi.SignResponse(signWith, auth.Sig, now.Unix(), out))
		w.WriteHeader(code)
		_, _ = w.Write(out)
	}))
}

func testConfig(t *testing.T, serverUrl, coordPub string) (*Config, string) {
	clientKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	u, _ := url.Parse(serverUrl)
	conf := `[Interface]
# Managed client (wgp-client) settings, ignored by wg-quick
# wgp-coordinator = ` + serverUrl + `/
# wgp-coordinator-ip = ` + u.Hostname() + `
# wgp-coordinator-key = ` + coordPub + `
Address = 10.11.12.5/32, fd00::5
PrivateKey = ` + clientKey.String() + `
DNS = 10.11.12.1
MTU = 1380

[Peer]
PublicKey = c2VydmVyc2VydmVyc2VydmVyc2VydmVyc2VydmVyMDA=
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`
	cfg, err := ParseConfig(strings.NewReader(conf))
	require.NoError(t, err)
	return cfg, clientKey.PublicKey().String()
}

func TestParseConfig(t *testing.T) {
	cfg, pub := testConfig(t, "http://127.0.0.1:8888", "coordkey")
	got, err := cfg.PublicKey()
	require.NoError(t, err)
	assert.Equal(t, pub, got)
	assert.True(t, cfg.Managed())
	assert.Equal(t, "http://127.0.0.1:8888", cfg.Coordinator) // trailing slash trimmed
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, cfg.CoordinatorIps)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.11.12.5/32"), netip.MustParsePrefix("fd00::5/128")},
		cfg.Addresses)
	assert.Equal(t, "vpn.example.com:51820", cfg.PeerEndpoint)
	assert.Len(t, cfg.PeerAllowedIps, 2)
	assert.Equal(t, "1380", cfg.Mtu)

	_, err = ParseConfig(strings.NewReader("[Interface]\nAddress = 10.0.0.1/32\n"))
	assert.Error(t, err)
}

func TestCoordinatorCall(t *testing.T) {
	coordKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	coordPub := coordKey.PublicKey().String()

	for _, tc := range []struct {
		name    string
		skew    time.Duration
		forge   bool
		wantErr string
	}{
		{name: "ok"},
		{name: "client clock off by 10 min: adopts the signed server time", skew: 10 * time.Minute},
		{name: "forged answer is rejected", forge: true, wantErr: "coordinator answer rejected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// the client key is only known after the config exists, so start the server behind a late-bound handler
			var srv *httptest.Server
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { srv.Config.Handler.ServeHTTP(w, r) })
			front := httptest.NewServer(handler)
			defer front.Close()
			cfg, clientPub := testConfig(t, front.URL, coordPub)
			srv = fakeCoordinator(t, coordKey.String(), clientPub, tc.skew, tc.forge)
			defer srv.Close()

			c, err := NewCoordinator(cfg)
			require.NoError(t, err)
			resp, err := c.SetExit(context.Background(), "none")
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, clientapi.ModeClient, resp.Mode)
			assert.Equal(t, http.MethodPut, resp.AssignedExit)
			resp, err = ChooseJumper(context.Background(), c, "any")
			require.NoError(t, err)
			assert.Equal(t, http.MethodPut, resp.AssignedExit)
		})
	}
}

func TestCoordinatorRejectsUnmanagedConfig(t *testing.T) {
	cfg := &Config{PrivateKey: "x", PeerPublicKey: "y"}
	_, err := NewCoordinator(cfg)
	assert.ErrorContains(t, err, "not a managed config")
}

func TestManage(t *testing.T) {
	coordKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	fetches := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches++
		assert.Equal(t, "/portal/api/v1/client/key", r.URL.Path)
		_, _ = io.WriteString(w, `{"Key":"`+coordKey.PublicKey().String()+`","Ips":["192.0.2.10"]}`)
	}))
	defer srv.Close()
	clientKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	path := t.TempDir() + "/plain.conf"
	plain := "[Interface]\r\nPrivateKey = " + clientKey.String() + "\r\nAddress = 10.0.0.5/32\r\n\r\n[Peer]\r\n" +
		"PublicKey = " + coordKey.PublicKey().String() + "\r\nEndpoint = vpn.example.com:51820\r\nAllowedIPs = 0.0.0.0/0\r\n"
	require.NoError(t, os.WriteFile(path, []byte(plain), 0o600))

	cfg, err := Manage(context.Background(), path, srv.URL+"/portal/")
	require.NoError(t, err)
	assert.True(t, cfg.Managed())
	assert.Equal(t, srv.URL+"/portal", cfg.Coordinator)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.10")}, cfg.CoordinatorIps)
	assert.Equal(t, "vpn.example.com:51820", cfg.PeerEndpoint)
	_, err = NewCoordinator(cfg) // the key derives
	require.NoError(t, err)

	// written into the file: the flag is needed once; the same URL again changes nothing, another one is refused
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.True(t, strings.HasSuffix(string(raw), plain))
	_, err = Manage(context.Background(), path, srv.URL+"/portal")
	require.NoError(t, err)
	assert.Equal(t, 1, fetches)
	_, err = Manage(context.Background(), path, "https://other.example.com")
	assert.ErrorContains(t, err, "already managed")
}

func TestManageTextAddress(t *testing.T) {
	plain := "[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\n"
	for _, base := range []string{"", "ftp://vpn.example.com", "https://"} {
		_, err := ManageText(context.Background(), plain, base)
		assert.ErrorContains(t, err, "not an http(s) URL", base)
	}
	// typed without its scheme: https, never plain http
	managed := "# wgp-coordinator = https://vpn.example.com\n# wgp-coordinator-key = k\n" + plain
	got, err := ManageText(context.Background(), managed, " vpn.example.com/ ")
	require.NoError(t, err)
	assert.Equal(t, managed, got)
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// TestRedial: dials that time out are tried again, other errors are not.
func TestRedial(t *testing.T) {
	dials := 0
	conn, err := redial(context.Background(), func() (net.Conn, error) {
		if dials++; dials < 3 {
			return nil, timeoutErr{}
		}
		c, _ := net.Pipe()
		return c, nil
	})
	if err != nil || conn == nil || dials != 3 {
		t.Fatalf("after two timeouts: %v, %d dials", err, dials)
	}
	dials = 0
	if _, err := redial(context.Background(), func() (net.Conn, error) {
		dials++
		return nil, errors.New("connection refused")
	}); err == nil || dials != 1 {
		t.Fatalf("refused: %v, %d dials", err, dials)
	}
	dials = 0 // several pinned IPs: one refused, one timed out, as the dialer reports them
	if _, err := redial(context.Background(), func() (net.Conn, error) {
		if dials++; dials < 2 {
			return nil, errors.Join(errors.New("connection refused"),
				&net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded})
		}
		return nil, errors.New("connection refused")
	}); err == nil || dials != 2 {
		t.Fatalf("joined: %v, %d dials", err, dials)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dials = 0
	if _, err := redial(ctx, func() (net.Conn, error) { dials++; return nil, timeoutErr{} }); err == nil || dials != 1 {
		t.Fatalf("cancelled: %v, %d dials", err, dials)
	}
}
