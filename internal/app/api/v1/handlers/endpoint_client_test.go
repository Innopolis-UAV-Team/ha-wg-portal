package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-pkgz/routegroup"

	"github.com/h44z/wg-portal/internal/config"
	"github.com/h44z/wg-portal/internal/domain"
	"github.com/h44z/wg-portal/pkg/clientapi"
)

type stubClientService struct {
	peer   domain.PeerIdentifier
	key    []byte
	exit   string
	jumper string
	stats  *clientapi.Stats
}

func (s *stubClientService) CoordinatorPublicKey(context.Context) (string, error) {
	return "coordinator-pub", nil
}

func (s *stubClientService) ClientKey(_ context.Context, id domain.PeerIdentifier) ([]byte, error) {
	if id != s.peer {
		return nil, domain.ErrNotFound
	}
	return s.key, nil
}

func (s *stubClientService) ClientPoll(_ context.Context, _ domain.PeerIdentifier, version, _ string) (
	*clientapi.PollResponse,
	error,
) {
	return &clientapi.PollResponse{Mode: clientapi.ModeClient, AssignedExit: version}, nil
}

func (s *stubClientService) ClientStats(_ context.Context, _ domain.PeerIdentifier, _ string,
	stats *clientapi.Stats) *clientapi.Probe {
	s.stats = stats
	return nil
}

func (s *stubClientService) ClientSetExit(_ context.Context, _ domain.PeerIdentifier, exit string) (
	*clientapi.PollResponse,
	error,
) {
	if exit == "bad" {
		return nil, domain.ErrInvalidData
	}
	s.exit = exit
	return &clientapi.PollResponse{Mode: clientapi.ModeClient, AssignedExit: exit}, nil
}

func (s *stubClientService) ClientDirectRules(context.Context) (*clientapi.DirectRules, error) {
	return &clientapi.DirectRules{}, nil
}

func (s *stubClientService) ClientSetJumper(_ context.Context, _ domain.PeerIdentifier, jumper string) (
	*clientapi.PollResponse,
	error,
) {
	s.jumper = jumper
	return &clientapi.PollResponse{Mode: clientapi.ModeClient, PreferredJumper: jumper}, nil
}

func (s *stubClientService) ClientDnsQuery(_ context.Context, clientIp string, query []byte) ([]byte, error) {
	if clientIp != "203.0.113.7" {
		return nil, domain.ErrNoPermission
	}
	return append([]byte("answer to "), query...), nil
}

func newClientTestServer(role config.HaRole, now time.Time) (*http.ServeMux, *stubClientService) {
	cfg := &config.Config{}
	cfg.Ha.Role = role
	cfg.Web.TrustedProxies = []string{"10.0.0.1"}
	cfg.Ha.DohUpstream = "pihole:53"
	svc := &stubClientService{peer: "client-key", key: bytes.Repeat([]byte{7}, 32)}
	e := NewClientEndpoint(cfg, svc)
	e.now = func() time.Time { return now }
	mux := http.NewServeMux()
	e.RegisterRoutes(routegroup.New(mux).Mount("/api/v1"))
	return mux, svc
}

func signedRequest(svc *stubClientService, method, path string, ts time.Time, body string) (*http.Request, string) {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	header, sig := clientapi.SignRequest(svc.key, string(svc.peer), method, path, ts.Unix(), []byte(body))
	req.Header.Set("Authorization", header)
	return req, sig
}

func TestClientIp(t *testing.T) {
	mux, _ := newClientTestServer(config.HaRoleOrchestrator, time.Now())
	for remote, want := range map[string]string{"10.0.0.1:4000": "203.0.113.7", "10.0.0.2:4000": "10.0.0.2"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/client/ip", nil)
		req.RemoteAddr = remote
		req.Header.Set("X-Forwarded-For", "203.0.113.7")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != want {
			t.Errorf("remote %s: %d %q, want %q", remote, rec.Code, rec.Body.String(), want)
		}
	}
}

func TestClientKey(t *testing.T) {
	mux, _ := newClientTestServer(config.HaRoleOrchestrator, time.Now())
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/client/key", nil))
	var got clientapi.KeyResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.Key != "coordinator-pub" {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
}

func TestClientPollSigned(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	mux, svc := newClientTestServer(config.HaRoleOrchestrator, now)

	req, sig := signedRequest(svc, http.MethodPost, "/api/v1/client/poll", now, `{"Version":"v9"}`)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("poll: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := clientapi.VerifyResponse(svc.key, sig, rec.Header().Get(clientapi.HeaderResponseSig),
		rec.Body.Bytes()); err != nil {
		t.Fatalf("response signature: %v", err)
	}
	var resp clientapi.PollResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.AssignedExit != "v9" {
		t.Fatalf("body: %s, %v", rec.Body.String(), err)
	}

	if svc.stats != nil {
		t.Fatal("stats of a client that sent none")
	}
	req, _ = signedRequest(svc, http.MethodPost, "/api/v1/client/poll", now,
		`{"Version":"v9","Stats":{"Os":"linux","Links":[{"Jumper":"alfa"}]}}`)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || svc.stats == nil || svc.stats.Links[0].Jumper != "alfa" {
		t.Fatalf("poll with stats: %d, %+v", rec.Code, svc.stats)
	}

	// a stale request gets a 401 with the signed server time
	req, sig = signedRequest(svc, http.MethodPost, "/api/v1/client/poll", now.Add(-2*time.Minute), `{}`)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	ts, err := clientapi.VerifyResponse(svc.key, sig, rec.Header().Get(clientapi.HeaderResponseSig),
		rec.Body.Bytes())
	if rec.Code != http.StatusUnauthorized || err != nil || ts != now.Unix() {
		t.Fatalf("stale: %d, ts %d, %v", rec.Code, ts, err)
	}

	// tampered body, unknown peer, no auth: unsigned 401
	req, _ = signedRequest(svc, http.MethodPost, "/api/v1/client/poll", now, `{}`)
	req.Body = http.NoBody
	unknown, _ := signedRequest(&stubClientService{peer: "other", key: svc.key}, http.MethodPost,
		"/api/v1/client/poll", now, `{}`)
	for name, r := range map[string]*http.Request{
		"tampered": req,
		"unknown":  unknown,
		"no auth":  httptest.NewRequest(http.MethodPost, "/api/v1/client/poll", nil),
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		if rec.Code != http.StatusUnauthorized || rec.Header().Get(clientapi.HeaderResponseSig) != "" {
			t.Errorf("%s: %d, sig %q", name, rec.Code, rec.Header().Get(clientapi.HeaderResponseSig))
		}
	}
}

func TestClientExitPut(t *testing.T) {
	now := time.Now()
	mux, svc := newClientTestServer(config.HaRoleStandalone, now)

	req, _ := signedRequest(svc, http.MethodPut, "/api/v1/client/exit", now, `{"Exit":"none"}`)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || svc.exit != "none" {
		t.Fatalf("set exit: %d %s", rec.Code, rec.Body.String())
	}

	req, _ = signedRequest(svc, http.MethodPut, "/api/v1/client/jumper", now, `{"Jumper":"alfa"}`)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || svc.jumper != "alfa" {
		t.Fatalf("set jumper: %d %s", rec.Code, rec.Body.String())
	}

	req, sig := signedRequest(svc, http.MethodPut, "/api/v1/client/exit", now, `{"Exit":"bad"}`)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	_, err := clientapi.VerifyResponse(svc.key, sig, rec.Header().Get(clientapi.HeaderResponseSig),
		rec.Body.Bytes())
	if rec.Code != http.StatusBadRequest || err != nil {
		t.Fatalf("invalid exit: %d, %v", rec.Code, err)
	}
}

func TestClientApiNotOnNodes(t *testing.T) {
	mux, _ := newClientTestServer(config.HaRoleNode, time.Now())
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/client/ip", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("node serves the client api: %d", rec.Code)
	}
}

func TestClientDnsQuery(t *testing.T) {
	mux, _ := newClientTestServer(config.HaRoleOrchestrator, time.Now())
	for _, tc := range []struct {
		remote, contentType string
		code                int
	}{
		{"10.0.0.1:4000", "application/dns-message", http.StatusOK},        // via the proxy, from the node's IP
		{"10.0.0.2:4000", "application/dns-message", http.StatusForbidden}, // not a node
		{"10.0.0.1:4000", "text/plain", http.StatusBadRequest},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/client/dns-query", strings.NewReader("q"))
		req.RemoteAddr = tc.remote
		req.Header.Set("X-Forwarded-For", "203.0.113.7")
		req.Header.Set("Content-Type", tc.contentType)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != tc.code || (tc.code == http.StatusOK && rec.Body.String() != "answer to q") {
			t.Errorf("%+v: %d %q", tc, rec.Code, rec.Body.String())
		}
	}
}
