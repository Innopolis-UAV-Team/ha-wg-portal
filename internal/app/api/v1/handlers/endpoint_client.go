package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-pkgz/routegroup"

	"github.com/h44z/wg-portal/internal/app/api/core/request"
	"github.com/h44z/wg-portal/internal/app/api/core/respond"
	"github.com/h44z/wg-portal/internal/app/api/v1/models"
	"github.com/h44z/wg-portal/internal/config"
	"github.com/h44z/wg-portal/internal/domain"
	"github.com/h44z/wg-portal/pkg/clientapi"
)

type ClientService interface {
	CoordinatorPublicKey(ctx context.Context) (string, error)
	ClientKey(ctx context.Context, id domain.PeerIdentifier) ([]byte, error)
	ClientPoll(ctx context.Context, id domain.PeerIdentifier, version, clientIp string) (*clientapi.PollResponse,
		error)
	ClientStats(ctx context.Context, id domain.PeerIdentifier, clientIp string,
		s *clientapi.Stats) *clientapi.Probe
	ClientSetExit(ctx context.Context, id domain.PeerIdentifier, exit string) (*clientapi.PollResponse, error)
	ClientSetJumper(ctx context.Context, id domain.PeerIdentifier, jumper string) (*clientapi.PollResponse, error)
	ClientDirectRules(ctx context.Context) (*clientapi.DirectRules, error)
	ClientDnsQuery(ctx context.Context, clientIp string, query []byte) ([]byte, error)
}

// ClientEndpoint is the coordinator client API used by wgp-client. Requests are signed with a key derived from
// the peer's WireGuard key (package clientapi), not with the admin basic auth. Responses are signed too.
type ClientEndpoint struct {
	cfg     *config.Config
	clients ClientService
	now     func() time.Time
}

func NewClientEndpoint(cfg *config.Config, clients ClientService) ClientEndpoint {
	return ClientEndpoint{cfg: cfg, clients: clients, now: time.Now}
}

func (e ClientEndpoint) GetName() string {
	return "ClientEndpoint"
}

func (e ClientEndpoint) RegisterRoutes(g *routegroup.Bundle) {
	if e.cfg.Ha.IsNode() { // only the coordinator (or a standalone server) serves clients
		return
	}
	g.HandleFunc("GET /client/ip", e.handleIpGet())
	g.HandleFunc("GET /client/key", e.handleKeyGet())
	g.HandleFunc("POST /client/poll", e.withClientAuth(e.handlePollPost))
	g.HandleFunc("PUT /client/exit", e.withClientAuth(e.handleExitPut))
	g.HandleFunc("PUT /client/jumper", e.withClientAuth(e.handleJumperPut))
	g.HandleFunc("GET /client/direct", e.withClientAuth(e.handleDirectGet))
	if e.cfg.Ha.DohUpstream != "" {
		g.HandleFunc("POST /client/dns-query", e.handleDnsQueryPost)
	}
}

// handleDnsQueryPost relays a DNS over HTTPS query (RFC 8484, POST) of a registered node to ha.doh_upstream.
//
// @ID client_handleDnsQueryPost
// @Tags Client
// @Summary DNS over HTTPS for the nodes' DNS forwarders (only callers with a registered node's public IP).
// @Accept application/dns-message
// @Produce application/dns-message
// @Success 200 {string} string
// @Failure 403 {string} string
// @Router /client/dns-query [post]
func (e ClientEndpoint) handleDnsQueryPost(w http.ResponseWriter, r *http.Request) {
	query, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65535))
	if err != nil || r.Header.Get("Content-Type") != "application/dns-message" {
		http.Error(w, "expected an application/dns-message body", http.StatusBadRequest)
		return
	}
	ctx := domain.SetUserInfo(r.Context(), domain.SystemAdminContextUserInfo())
	resp, err := e.clients.ClientDnsQuery(ctx, request.ClientIp(r, e.cfg.Web.TrustedProxies...), query)
	switch {
	case errors.Is(err, domain.ErrNoPermission):
		http.Error(w, "not a cluster node", http.StatusForbidden)
	case err != nil:
		slog.Warn("client api: dns query failed", "upstream", e.cfg.Ha.DohUpstream, "error", err)
		http.Error(w, "upstream failed", http.StatusBadGateway)
	default:
		respond.Data(w, http.StatusOK, "application/dns-message", resp)
	}
}

// handleIpGet returns the caller's IP.
//
// @ID client_handleIpGet
// @Tags Client
// @Summary Get the caller's IP as plain text (the default ha.probe_url).
// @Produce plain
// @Success 200 {string} string
// @Router /client/ip [get]
func (e ClientEndpoint) handleIpGet() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		respond.String(w, http.StatusOK, request.ClientIp(r, e.cfg.Web.TrustedProxies...))
	}
}

// handleKeyGet returns the coordinator's public key, so that wgp-client --coordinator can manage a plain config.
// It is public anyway: every managed config carries it. The client trusts it as far as it trusts TLS.
//
// @ID client_handleKeyGet
// @Tags Client
// @Summary The coordinator's client API public key and pinned addresses (used by wgp-client --coordinator).
// @Produce json
// @Success 200 {object} clientapi.KeyResponse
// @Failure 503 {object} models.Error
// @Router /client/key [get]
func (e ClientEndpoint) handleKeyGet() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key, err := e.clients.CoordinatorPublicKey(r.Context())
		if err != nil || key == "" {
			respond.JSON(w, http.StatusServiceUnavailable, models.Error{Code: http.StatusServiceUnavailable,
				Message: "no coordinator key yet"})
			return
		}
		respond.JSON(w, http.StatusOK, clientapi.KeyResponse{Key: key, Ips: e.cfg.Ha.CoordinatorIps})
	}
}

// handlePollPost marks the client managed and returns its configuration.
//
// @ID client_handlePollPost
// @Tags Client
// @Summary Poll the client configuration (used by wgp-client).
// @Param Authorization header string true "WGP-HMAC peer=<public key>, ts=<unix>, sig=<base64>"
// @Param request body clientapi.PollRequest true "The client version and, if its user shares them, quality figures"
// @Produce json
// @Success 200 {object} clientapi.PollResponse
// @Failure 401 {object} models.Error
// @Router /client/poll [post]
func (e ClientEndpoint) handlePollPost(ctx context.Context, peer domain.PeerIdentifier, r *http.Request,
	body []byte) (any, error) {
	var req clientapi.PollRequest
	if err := decodeClientBody(body, &req); err != nil {
		return nil, err
	}
	clientIp := request.ClientIp(r, e.cfg.Web.TrustedProxies...)
	resp, err := e.clients.ClientPoll(ctx, peer, req.Version, clientIp)
	if err == nil && req.Stats != nil {
		resp.Probe = e.clients.ClientStats(ctx, peer, clientIp, req.Stats)
	}
	return resp, err
}

// handleExitPut assigns the client's exit.
//
// @ID client_handleExitPut
// @Tags Client
// @Summary Set the client's exit: "" (interface default), "none" or an exit peer id (used by wgp-client).
// @Param Authorization header string true "WGP-HMAC peer=<public key>, ts=<unix>, sig=<base64>"
// @Param request body clientapi.SetExitRequest true "The exit"
// @Produce json
// @Success 200 {object} clientapi.PollResponse
// @Failure 400 {object} models.Error
// @Failure 401 {object} models.Error
// @Router /client/exit [put]
func (e ClientEndpoint) handleExitPut(ctx context.Context, peer domain.PeerIdentifier, _ *http.Request,
	body []byte) (any, error) {
	var req clientapi.SetExitRequest
	if err := decodeClientBody(body, &req); err != nil {
		return nil, err
	}
	return e.clients.ClientSetExit(ctx, peer, req.Exit)
}

// handleJumperPut sets the node the client prefers.
//
// @ID client_handleJumperPut
// @Tags Client
// @Summary Set the client's preferred node: "" (any) or a node id; the client moves there.
// @Param Authorization header string true "WGP-HMAC peer=<public key>, ts=<unix>, sig=<base64>"
// @Param request body clientapi.SetJumperRequest true "The node"
// @Produce json
// @Success 200 {object} clientapi.PollResponse
// @Failure 400 {object} models.Error
// @Failure 401 {object} models.Error
// @Router /client/jumper [put]
func (e ClientEndpoint) handleJumperPut(ctx context.Context, peer domain.PeerIdentifier, _ *http.Request,
	body []byte) (any, error) {
	var req clientapi.SetJumperRequest
	if err := decodeClientBody(body, &req); err != nil {
		return nil, err
	}
	return e.clients.ClientSetJumper(ctx, peer, req.Jumper)
}

// handleDirectGet returns the websites and networks that leave from the client itself, and what never may.
//
// @ID client_handleDirectGet
// @Tags Client
// @Summary Get the direct rules, whose hash the poll carries (used by the managed clients).
// @Param Authorization header string true "WGP-HMAC peer=<public key>, ts=<unix>, sig=<base64>"
// @Produce json
// @Success 200 {object} clientapi.DirectRules
// @Failure 401 {object} models.Error
// @Router /client/direct [get]
func (e ClientEndpoint) handleDirectGet(ctx context.Context, _ domain.PeerIdentifier, _ *http.Request,
	_ []byte) (any, error) {
	return e.clients.ClientDirectRules(ctx)
}

func decodeClientBody(body []byte, target any) error {
	if len(body) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, target); err != nil {
		return errors.Join(domain.ErrInvalidData, err)
	}
	return nil
}

// withClientAuth verifies the signed request and signs the response, bound to the request signature.
func (e ClientEndpoint) withClientAuth(
	fn func(ctx context.Context, peer domain.PeerIdentifier, r *http.Request, body []byte) (any, error),
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		if err != nil {
			respond.JSON(w, http.StatusBadRequest, models.Error{Code: http.StatusBadRequest, Message: err.Error()})
			return
		}
		auth, err := clientapi.ParseAuthorization(r.Header.Get("Authorization"))
		if err != nil {
			respond.JSON(w, http.StatusUnauthorized, models.Error{Code: http.StatusUnauthorized, Message: err.Error()})
			return
		}
		peer := domain.PeerIdentifier(auth.Peer)
		ctx := domain.SetUserInfo(r.Context(), domain.SystemAdminContextUserInfo())

		k, err := e.clients.ClientKey(ctx, peer)
		switch {
		case errors.Is(err, domain.ErrNotFound) || errors.Is(err, domain.ErrNoPermission):
			slog.Warn("client api: rejected peer", "peer", peer, "remote", r.RemoteAddr, "error", err)
			respond.JSON(w, http.StatusUnauthorized,
				models.Error{Code: http.StatusUnauthorized, Message: "unknown, disabled or expired peer"})
			return
		case err != nil:
			slog.Error("client api: key derivation failed", "peer", peer, "error", err)
			respond.JSON(w, http.StatusInternalServerError,
				models.Error{Code: http.StatusInternalServerError, Message: "internal error"})
			return
		}

		err = clientapi.VerifyRequest(k, auth, r.Method, r.URL.Path, body, e.now())
		switch {
		case errors.Is(err, clientapi.ErrStale): // signed, so the client can trust the server time in it
			e.respondSigned(w, k, auth.Sig, http.StatusUnauthorized,
				models.Error{Code: http.StatusUnauthorized, Message: err.Error()})
			return
		case err != nil:
			slog.Warn("client api: bad signature", "peer", peer, "remote", r.RemoteAddr)
			respond.JSON(w, http.StatusUnauthorized, models.Error{Code: http.StatusUnauthorized, Message: err.Error()})
			return
		}

		result, err := fn(ctx, peer, r, body)
		if err != nil {
			code, msg := ParseServiceError(err)
			e.respondSigned(w, k, auth.Sig, code, msg)
			return
		}
		e.respondSigned(w, k, auth.Sig, http.StatusOK, result)
	}
}

func (e ClientEndpoint) respondSigned(w http.ResponseWriter, k []byte, reqSig string, code int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		respond.JSON(w, http.StatusInternalServerError,
			models.Error{Code: http.StatusInternalServerError, Message: err.Error()})
		return
	}
	w.Header().Set(clientapi.HeaderResponseSig, clientapi.SignResponse(k, reqSig, e.now().Unix(), body))
	respond.Data(w, code, "application/json", body)
}
