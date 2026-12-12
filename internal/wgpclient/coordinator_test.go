package wgpclient

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/h44z/wg-portal/internal/clientapi"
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
		})
	}
}

func TestCoordinatorRejectsUnmanagedConfig(t *testing.T) {
	cfg := &Config{PrivateKey: "x", PeerPublicKey: "y"}
	_, err := NewCoordinator(cfg)
	assert.ErrorContains(t, err, "not a managed config")
}
