package wgpclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

func TestStateCache(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "state.json")
	_, err := loadState(path)
	require.Error(t, err)
	want := &clientapi.PollResponse{Mode: clientapi.ModeExit, ExitPort: 51901,
		Jumpers: []clientapi.Jumper{{NodeId: "a", MeshIndex: 1, Ip: "203.0.113.10"}}}
	require.NoError(t, saveJson(path, want))
	got, err := loadState(path)
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

// TestRunSharesStats: nothing is sent without consent, and nothing from before it.
func TestRunSharesStats(t *testing.T) {
	const wait = 20 * time.Second
	serverKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	var share atomic.Bool
	reqs := make(chan clientapi.PollRequest, 10)
	cfg, err := ParseConfig(strings.NewReader(plainConf))
	require.NoError(t, err)
	pub, err := cfg.PublicKey()
	require.NoError(t, err)
	k, err := clientapi.DeriveKey(serverKey.String(), pub)
	require.NoError(t, err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, err := clientapi.ParseAuthorization(r.Header.Get("Authorization"))
		if err != nil {
			t.Error(err)
			return
		}
		answer := func(v any) {
			body, _ := json.Marshal(v)
			w.Header().Set(clientapi.HeaderResponseSig, clientapi.SignResponse(k, auth.Sig, time.Now().Unix(), body))
			_, _ = w.Write(body)
		}
		if r.URL.Path == "/api/v1/client/direct" {
			answer(clientapi.DirectRules{Prefixes: []string{"203.0.113.0/24"}})
			return
		}
		var req clientapi.PollRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		reqs <- req
		resp := pollResp()
		resp.CoordinatorIps = nil
		resp.JumperIp = "127.0.0.1"
		resp.DirectRules = "h1"
		answer(resp)
	}))
	defer srv.Close()
	cfg.Coordinator, cfg.CoordinatorKey = srv.URL, serverKey.PublicKey().String()
	statePath := filepath.Join(t.TempDir(), "s.json")
	ctx, cancel := context.WithCancel(context.Background())
	pollNow, done, rounds := make(chan struct{}), make(chan error, 1), make(chan struct{}, 100)
	go func() {
		done <- Run(ctx, cfg, "t", Hooks{StatePath: statePath, Tunnel: &fakeTunnel{},
			PollNow: pollNow, ShareStats: share.Load, Report: func(Live) { rounds <- struct{}{} }})
	}()
	defer func() { cancel(); <-done }()
	next := func() clientapi.PollRequest {
		select {
		case r := <-reqs:
			return r
		case <-time.After(wait):
			t.Fatal("no poll")
			return clientapi.PollRequest{}
		}
	}
	require.Nil(t, next().Stats)
	time.Sleep(healthInterval + time.Second) // a health round without consent
	rules, err := LoadDirectRules(statePath) // fetched as the poll announced them
	require.NoError(t, err)
	assert.Equal(t, []string{"203.0.113.0/24"}, rules.Prefixes)
	share.Store(true)
	pollNow <- struct{}{}
	s := next().Stats
	require.NotNil(t, s)
	assert.Empty(t, s.Links, "collected before the user agreed")
}
