package wireguard

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/h44z/wg-portal/internal/app"
	"github.com/h44z/wg-portal/internal/domain"
)

// maxPendingRequests limits the undecided requests of a user, each one mails the admins.
const maxPendingRequests = 10

// GetRequestRealms returns the realms a user can request a peer in, the main realm of each interface first, only with
// the fields a non-admin may see. Users of the result only has the current user, in their own realm.
func (m Manager) GetRequestRealms(ctx context.Context) ([]domain.Realm, error) {
	user := domain.GetUserInfo(ctx)
	interfaces, err := m.db.GetAllInterfaces(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to load interfaces: %w", err)
	}
	realms, err := m.db.GetRealms(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to load realms: %w", err)
	}

	var out []domain.Realm
	for _, iface := range interfaces {
		if iface.Type != domain.InterfaceTypeServer || iface.IsDisabled() ||
			(!user.IsAdmin && !iface.IsUserAllowed(user.Id, m.cfg)) {
			continue
		}
		main := len(out)
		out = append(out, domain.Realm{InterfaceIdentifier: iface.Identifier})
		own := main
		for _, r := range interfaceRealms(realms, iface.Identifier) {
			if slices.Contains(r.Users, user.Id) {
				own = len(out)
			}
			out = append(out, domain.Realm{Id: r.Id, Name: r.Name, InterfaceIdentifier: iface.Identifier})
		}
		out[own].Users = []domain.UserIdentifier{user.Id}
	}
	return out, nil
}

// GetPeerRequests returns the requests of all users, the newest first.
func (m Manager) GetPeerRequests(ctx context.Context) ([]domain.PeerRequest, error) {
	if err := domain.ValidateAdminAccessRights(ctx); err != nil {
		return nil, err
	}
	return m.db.GetPeerRequests(ctx, "")
}

// GetOwnPeerRequests returns the requests of the current user, the newest first.
func (m Manager) GetOwnPeerRequests(ctx context.Context) ([]domain.PeerRequest, error) {
	return m.db.GetPeerRequests(ctx, domain.GetUserInfo(ctx).Id)
}

// CreatePeerRequest saves a request of the current user. Only its realm, name and purpose are used.
func (m Manager) CreatePeerRequest(ctx context.Context, in *domain.PeerRequest) (*domain.PeerRequest, error) {
	r := domain.PeerRequest{
		UserIdentifier:      domain.GetUserInfo(ctx).Id,
		InterfaceIdentifier: in.InterfaceIdentifier,
		RealmId:             in.RealmId,
		Name:                domain.SanitizeString(in.Name, 64),
		Purpose:             domain.SanitizeString(in.Purpose, 1000),
		CreatedAt:           time.Now(),
		Status:              domain.PeerRequestPending,
	}
	if r.Name == "" || r.Purpose == "" {
		return nil, fmt.Errorf("%w: a request needs a name and a purpose", domain.ErrInvalidData)
	}
	if err := m.validateRequestRealm(ctx, r.InterfaceIdentifier, r.RealmId); err != nil {
		return nil, err
	}
	// shortcut: no lock, parallel requests may exceed the limit by a few
	own, err := m.GetOwnPeerRequests(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to load requests: %w", err)
	}
	pending := 0
	for _, o := range own {
		if o.Status == domain.PeerRequestPending {
			pending++
		}
	}
	if pending >= maxPendingRequests {
		return nil, fmt.Errorf("%w: %d requests are still waiting for a decision", domain.ErrInvalidData, pending)
	}

	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	r.Id = hex.EncodeToString(raw)
	if err := m.db.CreatePeerRequest(ctx, &r); err != nil {
		return nil, fmt.Errorf("failed to save request: %w", err)
	}
	slog.InfoContext(ctx, "peer requested", "request", r.Id, "user", r.UserIdentifier, "interface",
		r.InterfaceIdentifier, "realm", r.RealmId)
	m.bus.Publish(app.TopicPeerRequestCreated, r)
	return &r, nil
}

// validateRequestRealm checks that the current user may choose the realm.
func (m Manager) validateRequestRealm(ctx context.Context, id domain.InterfaceIdentifier, realmId string) error {
	realms, err := m.GetRequestRealms(ctx)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(realms, func(r domain.Realm) bool {
		return r.InterfaceIdentifier == id && r.Id == realmId
	}) {
		return fmt.Errorf("%w: there is no realm %q on interface %q", domain.ErrInvalidData, realmId, id)
	}
	return nil
}

// ApprovePeerRequest creates the peer of a pending request, in the given realm.
func (m Manager) ApprovePeerRequest(ctx context.Context, id string, iface domain.InterfaceIdentifier, realmId string) (
	*domain.PeerRequest, error) {
	if err := domain.ValidateAdminAccessRights(ctx); err != nil {
		return nil, err
	}
	if err := m.validateRequestRealm(ctx, iface, realmId); err != nil {
		return nil, err
	}
	r, err := m.db.GetPeerRequest(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("unable to find request %s: %w", id, err)
	}
	user, err := m.db.GetUser(ctx, r.UserIdentifier)
	if err != nil {
		return nil, fmt.Errorf("unable to find user %s: %w", r.UserIdentifier, err)
	}
	if user.IsDisabled() || user.IsLocked() {
		return nil, fmt.Errorf("%w: user %s is disabled or locked", domain.ErrInvalidData, r.UserIdentifier)
	}

	// decide first, so that a second approval at the same time cannot create a second peer
	r.InterfaceIdentifier, r.RealmId = iface, realmId
	if err := m.decidePeerRequest(ctx, r, domain.PeerRequestApproved, ""); err != nil {
		return nil, err
	}
	peer, err := m.createRequestedPeer(ctx, r)
	if err != nil {
		r.Status, r.DecidedBy, r.DecidedAt = domain.PeerRequestPending, "", nil
		if undoErr := m.db.UpdatePeerRequest(ctx, r, domain.PeerRequestApproved); undoErr != nil {
			err = errors.Join(err, fmt.Errorf("request %s stays approved without a peer: %w", id, undoErr))
		}
		return nil, fmt.Errorf("failed to create the peer: %w", err)
	}
	r.PeerIdentifier = peer.Identifier
	if err := m.db.UpdatePeerRequest(ctx, r, domain.PeerRequestApproved); err != nil {
		// the peer exists, the request only lacks the reference to it
		slog.ErrorContext(ctx, "failed to save the peer of a request", "request", id, "peer", peer.Identifier,
			"error", err)
	}
	m.bus.Publish(app.TopicPeerRequestUpdated, *r)
	return r, nil
}

func (m Manager) createRequestedPeer(ctx context.Context, r *domain.PeerRequest) (*domain.Peer, error) {
	peer, err := m.PrepareRealmPeer(ctx, r.InterfaceIdentifier, r.RealmId)
	if err != nil {
		return nil, err
	}
	peer.UserIdentifier = r.UserIdentifier
	peer.DisplayName = r.Name
	return m.CreatePeer(ctx, peer)
}

// RejectPeerRequest rejects a pending request, the user sees the reason.
func (m Manager) RejectPeerRequest(ctx context.Context, id, reason string) (*domain.PeerRequest, error) {
	if err := domain.ValidateAdminAccessRights(ctx); err != nil {
		return nil, err
	}
	if reason = domain.SanitizeString(reason, 1000); reason == "" {
		return nil, fmt.Errorf("%w: a rejection needs a reason", domain.ErrInvalidData)
	}
	r, err := m.db.GetPeerRequest(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("unable to find request %s: %w", id, err)
	}
	if err := m.decidePeerRequest(ctx, r, domain.PeerRequestRejected, reason); err != nil {
		return nil, err
	}
	m.bus.Publish(app.TopicPeerRequestUpdated, *r)
	return r, nil
}

// decidePeerRequest saves the decision, unless somebody else decided in the meantime.
func (m Manager) decidePeerRequest(ctx context.Context, r *domain.PeerRequest, status domain.PeerRequestStatus,
	reason string) error {
	now := time.Now()
	r.Status, r.Reason, r.DecidedBy, r.DecidedAt = status, reason, domain.GetUserInfo(ctx).Id, &now
	err := m.db.UpdatePeerRequest(ctx, r, domain.PeerRequestPending)
	if errors.Is(err, domain.ErrNotFound) {
		return fmt.Errorf("%w: request %s is already decided", domain.ErrInvalidData, r.Id)
	}
	if err != nil {
		return fmt.Errorf("failed to save the decision: %w", err)
	}
	slog.InfoContext(ctx, "peer request decided", "request", r.Id, "status", status, "user", r.UserIdentifier,
		"by", r.DecidedBy)
	return nil
}
