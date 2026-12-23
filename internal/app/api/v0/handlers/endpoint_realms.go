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

type RealmService interface {
	GetRealms(ctx context.Context) ([]domain.RealmInfo, error)
	SaveRealm(ctx context.Context, realm *domain.Realm) (*domain.Realm, error)
	DeleteRealm(ctx context.Context, id string) error
}

type RealmEndpoint struct {
	authenticator Authenticator
	realms        RealmService
}

func NewRealmEndpoint(authenticator Authenticator, realms RealmService) RealmEndpoint {
	return RealmEndpoint{authenticator: authenticator, realms: realms}
}

func (e RealmEndpoint) GetName() string {
	return "RealmEndpoint"
}

func (e RealmEndpoint) RegisterRoutes(g *routegroup.Bundle) {
	apiGroup := g.Mount("/realms")
	apiGroup.Use(e.authenticator.LoggedIn(ScopeAdmin))
	apiGroup.Use(e.authenticator.RequireNonDefaultPassword())

	apiGroup.HandleFunc("GET /all", e.handleAllGet())
	apiGroup.HandleFunc("POST /new", e.handleSave(false))
	apiGroup.HandleFunc("PUT /{id}", e.handleSave(true))
	apiGroup.HandleFunc("DELETE /{id}", e.handleDelete())
}

// handleAllGet returns the realms of all server interfaces.
//
// @ID realms_handleAllGet
// @Tags Realms
// @Summary Get the realms of all server interfaces, the main realm (empty Id) of each first.
// @Produce json
// @Success 200 {object} []model.Realm
// @Router /realms/all [get]
func (e RealmEndpoint) handleAllGet() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		realms, err := e.realms.GetRealms(r.Context())
		if err != nil {
			haError(w, err)
			return
		}
		out := make([]model.Realm, len(realms))
		for i, x := range realms {
			out[i] = model.NewRealm(x)
		}
		respond.JSON(w, http.StatusOK, out)
	}
}

// handleSave creates (POST) or updates (PUT) a realm.
//
// @ID realms_handleSave
// @Tags Realms
// @Summary Create a realm, or change the name and users of one.
// @Param id path string false "The realm id (PUT only)"
// @Param request body model.RealmRequest true "The realm"
// @Produce json
// @Success 200 {object} model.Realm
// @Failure 400 {object} model.Error
// @Router /realms/new [post]
// @Router /realms/{id} [put]
func (e RealmEndpoint) handleSave(update bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req model.RealmRequest
		if err := request.BodyJson(r, &req); err != nil {
			badRequest(w, err)
			return
		}
		realm := &domain.Realm{Name: req.Name, InterfaceIdentifier: domain.InterfaceIdentifier(req.InterfaceIdentifier),
			SubnetsStr: req.Subnet}
		if update {
			realm.Id = request.Path(r, "id")
		}
		for _, u := range req.Users {
			realm.Users = append(realm.Users, domain.UserIdentifier(u))
		}
		saved, err := e.realms.SaveRealm(r.Context(), realm)
		if err != nil {
			haError(w, err)
			return
		}
		respond.JSON(w, http.StatusOK, model.NewRealm(domain.RealmInfo{Realm: *saved}))
	}
}

// handleDelete deletes a realm without peers.
//
// @ID realms_handleDelete
// @Tags Realms
// @Summary Delete a realm. Its peers join the main realm; refused if their subnet would be removed with it.
// @Param id path string true "The realm id"
// @Success 204 "No content"
// @Failure 400 {object} model.Error
// @Router /realms/{id} [delete]
func (e RealmEndpoint) handleDelete() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := e.realms.DeleteRealm(r.Context(), request.Path(r, "id")); err != nil {
			haError(w, err)
			return
		}
		respond.Status(w, http.StatusNoContent)
	}
}
