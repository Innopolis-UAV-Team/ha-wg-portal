package wireguard

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/h44z/wg-portal/internal/domain"
)

func requestManager() (m Manager, db *addressMockDB, bob, admin context.Context) {
	m, db, _, admin = addressManager()
	db.realms = []domain.Realm{{Id: "g", Name: "guest", InterfaceIdentifier: "wg0", SubnetsStr: "10.69.1.0/24",
		Users: []domain.UserIdentifier{"bob", "eve"}}}
	bob = domain.SetUserInfo(context.Background(), &domain.ContextUserInfo{Id: "bob"})
	return m, db, bob, admin
}

func TestPeerRequest_Approve(t *testing.T) {
	m, db, bob, admin := requestManager()

	realms, err := m.GetRequestRealms(bob)
	require.NoError(t, err)
	require.Len(t, realms, 2)
	assert.Empty(t, realms[0].Users, "main is not bob's realm")
	assert.Equal(t, []domain.UserIdentifier{"bob"}, realms[1].Users, "must not name the other users")
	assert.Empty(t, realms[1].SubnetsStr)

	// the fields a user has no say in are ignored
	r, err := m.CreatePeerRequest(bob, &domain.PeerRequest{InterfaceIdentifier: "wg0", RealmId: "g",
		Name: " laptop\n", Purpose: "work", UserIdentifier: "admin", Status: domain.PeerRequestApproved})
	require.NoError(t, err)
	assert.Equal(t, domain.UserIdentifier("bob"), r.UserIdentifier)
	assert.Equal(t, domain.PeerRequestPending, r.Status)
	assert.Equal(t, "laptop", r.Name)
	assert.Empty(t, db.savedPeers, "no peer before the approval")

	_, err = m.ApprovePeerRequest(bob, r.Id, "wg0", "g")
	assert.ErrorIs(t, err, domain.ErrNoPermission)
	_, err = m.RejectPeerRequest(bob, r.Id, "no")
	assert.ErrorIs(t, err, domain.ErrNoPermission)
	_, err = m.GetPeerRequests(bob)
	assert.ErrorIs(t, err, domain.ErrNoPermission)

	// the admin moves it to the main realm
	done, err := m.ApprovePeerRequest(admin, r.Id, "wg0", "")
	require.NoError(t, err)
	peer := db.savedPeers[done.PeerIdentifier]
	require.NotNil(t, peer)
	assert.Equal(t, domain.UserIdentifier("bob"), peer.UserIdentifier)
	assert.Equal(t, "laptop", peer.DisplayName)
	assert.Equal(t, "10.69.0.2/32", peer.Interface.AddressStr())
	assert.Equal(t, *done, db.requests[r.Id])
	assert.Equal(t, domain.UserIdentifier("admin"), done.DecidedBy)

	// decided once
	_, err = m.ApprovePeerRequest(admin, r.Id, "wg0", "g")
	assert.ErrorIs(t, err, domain.ErrInvalidData)
	_, err = m.RejectPeerRequest(admin, r.Id, "no")
	assert.ErrorIs(t, err, domain.ErrInvalidData)
	assert.Len(t, db.savedPeers, 1)
}

func TestPeerRequest_ApproveFails(t *testing.T) {
	m, db, bob, admin := requestManager()
	r, err := m.CreatePeerRequest(bob, &domain.PeerRequest{InterfaceIdentifier: "wg0", RealmId: "g", Name: "a",
		Purpose: "b"})
	require.NoError(t, err)

	now := time.Now()
	db.user.Disabled = &now
	_, err = m.ApprovePeerRequest(admin, r.Id, "wg0", "g")
	assert.ErrorIs(t, err, domain.ErrInvalidData)
	assert.Equal(t, domain.PeerRequestPending, db.requests[r.Id].Status)
	db.user.Disabled = nil

	// the peer cannot be created: the request waits again
	validator := PeerValidator(func(context.Context, *domain.Peer) error { return domain.ErrInvalidData })
	m.peerValidator = &atomic.Pointer[PeerValidator]{}
	m.SetPeerValidator(validator)
	_, err = m.ApprovePeerRequest(admin, r.Id, "wg0", "g")
	assert.ErrorIs(t, err, domain.ErrInvalidData)
	assert.Equal(t, domain.PeerRequestPending, db.requests[r.Id].Status)
	assert.Nil(t, db.requests[r.Id].DecidedAt)
	assert.Empty(t, db.savedPeers)
	m.peerValidator = nil

	done, err := m.ApprovePeerRequest(admin, r.Id, "wg0", "g")
	require.NoError(t, err)
	assert.Equal(t, "10.69.1.1/32", db.savedPeers[done.PeerIdentifier].Interface.AddressStr())
}

func TestPeerRequest_RejectAndLimits(t *testing.T) {
	m, db, bob, admin := requestManager()
	valid := domain.PeerRequest{InterfaceIdentifier: "wg0", Name: "a", Purpose: "b"}
	for name, change := range map[string]func(r *domain.PeerRequest){
		"no name": func(r *domain.PeerRequest) { r.Name = " " }, "no purpose": func(r *domain.PeerRequest) { r.Purpose = "" },
		"unknown realm":     func(r *domain.PeerRequest) { r.RealmId = "x" },
		"unknown interface": func(r *domain.PeerRequest) { r.InterfaceIdentifier = "wg9" },
	} {
		r := valid
		change(&r)
		_, err := m.CreatePeerRequest(bob, &r)
		assert.ErrorIs(t, err, domain.ErrInvalidData, name)
	}

	r, err := m.CreatePeerRequest(bob, &valid)
	require.NoError(t, err)
	_, err = m.RejectPeerRequest(admin, r.Id, " ")
	assert.ErrorIs(t, err, domain.ErrInvalidData, "needs a reason")
	_, err = m.RejectPeerRequest(admin, r.Id, "ask your lead")
	require.NoError(t, err)
	assert.Equal(t, "ask your lead", db.requests[r.Id].Reason)
	assert.Empty(t, db.savedPeers)

	for i := range maxPendingRequests { // the rejected one does not count
		_, err = m.CreatePeerRequest(bob, &valid)
		require.NoError(t, err, fmt.Sprint(i))
	}
	_, err = m.CreatePeerRequest(bob, &valid)
	assert.ErrorIs(t, err, domain.ErrInvalidData)
	eve := domain.SetUserInfo(context.Background(), &domain.ContextUserInfo{Id: "eve"})
	_, err = m.CreatePeerRequest(eve, &valid)
	assert.NoError(t, err, "the limit is per user")
	own, err := m.GetOwnPeerRequests(eve)
	require.NoError(t, err)
	assert.Len(t, own, 1)
}
