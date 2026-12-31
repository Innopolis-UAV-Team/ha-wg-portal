package adapters

import (
	"context"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/h44z/wg-portal/internal/config"
	"github.com/h44z/wg-portal/internal/domain"
)

func TestSqlRepo_PeerRequests(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:requests?mode=memory&cache=shared"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&domain.PeerRequest{}))
	repo, ctx := &SqlRepo{db: db, cfg: &config.Config{}}, context.Background()

	now := time.Now()
	for id, user := range map[string]domain.UserIdentifier{"a": "bob", "b": "eve"} {
		require.NoError(t, repo.CreatePeerRequest(ctx, &domain.PeerRequest{Id: id, UserIdentifier: user, Name: "n",
			CreatedAt: now, Status: domain.PeerRequestPending}))
	}
	own, err := repo.GetPeerRequests(ctx, "bob")
	require.NoError(t, err)
	require.Len(t, own, 1)
	all, err := repo.GetPeerRequests(ctx, "")
	require.NoError(t, err)
	require.Len(t, all, 2)

	r := own[0]
	r.Status, r.DecidedBy, r.DecidedAt = domain.PeerRequestApproved, "admin", &now
	require.NoError(t, repo.UpdatePeerRequest(ctx, &r, domain.PeerRequestPending))
	require.ErrorIs(t, repo.UpdatePeerRequest(ctx, &r, domain.PeerRequestPending), domain.ErrNotFound, "decided once")

	// an undone decision clears its fields again
	r.Status, r.DecidedBy, r.DecidedAt = domain.PeerRequestPending, "", nil
	require.NoError(t, repo.UpdatePeerRequest(ctx, &r, domain.PeerRequestApproved))
	got, err := repo.GetPeerRequest(ctx, "a")
	require.NoError(t, err)
	require.Empty(t, got.DecidedBy)
	require.Nil(t, got.DecidedAt)
	require.Equal(t, "n", got.Name)
	other, err := repo.GetPeerRequest(ctx, "b")
	require.NoError(t, err)
	require.Equal(t, domain.UserIdentifier("eve"), other.UserIdentifier)

	_, err = repo.GetPeerRequest(ctx, "c")
	require.ErrorIs(t, err, domain.ErrNotFound)
}
