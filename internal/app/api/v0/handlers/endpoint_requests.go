package handlers

import (
	"context"
	"net/http"

	"github.com/go-pkgz/routegroup"

	"github.com/h44z/wg-portal/internal/app/api/core/request"
	"github.com/h44z/wg-portal/internal/app/api/core/respond"
	"github.com/h44z/wg-portal/internal/app/api/v0/model"
	"github.com/h44z/wg-portal/internal/domain"
)

type PeerRequestService interface {
	GetRequestRealms(ctx context.Context) ([]domain.Realm, error)
	GetPeerRequests(ctx context.Context) ([]domain.PeerRequest, error)
	GetOwnPeerRequests(ctx context.Context) ([]domain.PeerRequest, error)
	CreatePeerRequest(ctx context.Context, r *domain.PeerRequest) (*domain.PeerRequest, error)
	ApprovePeerRequest(ctx context.Context, id string, iface domain.InterfaceIdentifier, realmId string) (
		*domain.PeerRequest, error)
	RejectPeerRequest(ctx context.Context, id, reason string) (*domain.PeerRequest, error)
}

type PeerRequestEndpoint struct {
	authenticator Authenticator
	requests      PeerRequestService
}

func NewPeerRequestEndpoint(authenticator Authenticator, requests PeerRequestService) PeerRequestEndpoint {
	return PeerRequestEndpoint{authenticator: authenticator, requests: requests}
}

func (e PeerRequestEndpoint) GetName() string {
	return "PeerRequestEndpoint"
}

func (e PeerRequestEndpoint) RegisterRoutes(g *routegroup.Bundle) {
	apiGroup := g.Mount("/requests")
	apiGroup.Use(e.authenticator.LoggedIn())
	apiGroup.Use(e.authenticator.RequireNonDefaultPassword())
	admin := e.authenticator.LoggedIn(ScopeAdmin)

	apiGroup.HandleFunc("GET /realms", e.handleRealmsGet())
	apiGroup.HandleFunc("GET /mine", e.handleMineGet())
	apiGroup.HandleFunc("POST /new", e.handleCreatePost())
	apiGroup.With(admin).HandleFunc("GET /all", e.handleAllGet())
	apiGroup.With(admin).HandleFunc("POST /{id}/approve", e.handleApprovePost())
	apiGroup.With(admin).HandleFunc("POST /{id}/reject", e.handleRejectPost())
}

// handleRealmsGet returns the realms a peer can be requested in.
//
// @ID requests_handleRealmsGet
// @Tags Requests
// @Summary Get the realms a peer can be requested in, the main realm (empty Id) of each interface first.
// @Produce json
// @Success 200 {object} []model.RequestRealm
// @Router /requests/realms [get]
func (e PeerRequestEndpoint) handleRealmsGet() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		realms, err := e.requests.GetRequestRealms(r.Context())
		if err != nil {
			haError(w, err)
			return
		}
		out := make([]model.RequestRealm, len(realms))
		for i, x := range realms {
			out[i] = model.RequestRealm{Id: x.Id, Name: x.Name, InterfaceIdentifier: string(x.InterfaceIdentifier),
				Own: len(x.Users) > 0}
		}
		respond.JSON(w, http.StatusOK, out)
	}
}

// handleMineGet returns the requests of the current user.
//
// @ID requests_handleMineGet
// @Tags Requests
// @Summary Get the peer requests of the current user, the newest first.
// @Produce json
// @Success 200 {object} []model.PeerRequest
// @Router /requests/mine [get]
func (e PeerRequestEndpoint) handleMineGet() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		requests, err := e.requests.GetOwnPeerRequests(r.Context())
		if err != nil {
			haError(w, err)
			return
		}
		respond.JSON(w, http.StatusOK, model.NewPeerRequests(requests))
	}
}

// handleAllGet returns the requests of all users.
//
// @ID requests_handleAllGet
// @Tags Requests
// @Summary Get the peer requests of all users, the newest first (admins only).
// @Produce json
// @Success 200 {object} []model.PeerRequest
// @Router /requests/all [get]
func (e PeerRequestEndpoint) handleAllGet() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		requests, err := e.requests.GetPeerRequests(r.Context())
		if err != nil {
			haError(w, err)
			return
		}
		respond.JSON(w, http.StatusOK, model.NewPeerRequests(requests))
	}
}

// handleCreatePost requests a peer for the current user.
//
// @ID requests_handleCreatePost
// @Tags Requests
// @Summary Request a peer for the current user. An admin has to approve it.
// @Param request body model.NewPeerRequestRequest true "The request"
// @Produce json
// @Success 200 {object} model.PeerRequest
// @Failure 400 {object} model.Error
// @Router /requests/new [post]
func (e PeerRequestEndpoint) handleCreatePost() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req model.NewPeerRequestRequest
		if err := request.BodyJson(r, &req); err != nil {
			badRequest(w, err)
			return
		}
		created, err := e.requests.CreatePeerRequest(r.Context(), &domain.PeerRequest{
			InterfaceIdentifier: domain.InterfaceIdentifier(req.InterfaceIdentifier),
			RealmId:             req.RealmId, Name: req.Name, Purpose: req.Purpose,
		})
		if err != nil {
			haError(w, err)
			return
		}
		respond.JSON(w, http.StatusOK, model.NewPeerRequest(*created))
	}
}

// handleApprovePost approves a request and creates its peer.
//
// @ID requests_handleApprovePost
// @Tags Requests
// @Summary Approve a pending peer request (admins only). This creates the peer in the given realm.
// @Param id path string true "The request id"
// @Param request body model.ApprovePeerRequest true "The realm of the peer"
// @Produce json
// @Success 200 {object} model.PeerRequest
// @Failure 400 {object} model.Error
// @Router /requests/{id}/approve [post]
func (e PeerRequestEndpoint) handleApprovePost() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req model.ApprovePeerRequest
		if err := request.BodyJson(r, &req); err != nil {
			badRequest(w, err)
			return
		}
		decided, err := e.requests.ApprovePeerRequest(r.Context(), request.Path(r, "id"),
			domain.InterfaceIdentifier(req.InterfaceIdentifier), req.RealmId)
		if err != nil {
			haError(w, err)
			return
		}
		respond.JSON(w, http.StatusOK, model.NewPeerRequest(*decided))
	}
}

// handleRejectPost rejects a request.
//
// @ID requests_handleRejectPost
// @Tags Requests
// @Summary Reject a pending peer request with a reason (admins only).
// @Param id path string true "The request id"
// @Param request body model.RejectPeerRequest true "The reason, shown to the user"
// @Produce json
// @Success 200 {object} model.PeerRequest
// @Failure 400 {object} model.Error
// @Router /requests/{id}/reject [post]
func (e PeerRequestEndpoint) handleRejectPost() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req model.RejectPeerRequest
		if err := request.BodyJson(r, &req); err != nil {
			badRequest(w, err)
			return
		}
		decided, err := e.requests.RejectPeerRequest(r.Context(), request.Path(r, "id"), req.Reason)
		if err != nil {
			haError(w, err)
			return
		}
		respond.JSON(w, http.StatusOK, model.NewPeerRequest(*decided))
	}
}
