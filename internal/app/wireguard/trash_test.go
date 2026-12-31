package wireguard

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/h44z/wg-portal/internal/config"
	"github.com/h44z/wg-portal/internal/domain"
)

// newTrashTestManager returns a manager on a real database with the interface wg0 and its peer "peer".
func newTrashTestManager(t *testing.T) (Manager, *gorm.DB) {
	t.Helper()
	collector, db, _ := newStatisticsTestCollector(t)
	cfg := &config.Config{}
	cfg.Advanced.TrashRetention = time.Hour
	return Manager{cfg: cfg, bus: &mockBus{}, db: collector.db.(*statisticsTestRepo).SqlRepo,
		wg: &ControllerManager{controllers: map[domain.InterfaceBackend]backendInstance{
			config.LocalBackendName: {Implementation: &mockController{}},
		}}}, db
}

func TestCheckTrashedPeers(t *testing.T) {
	ago := func(d time.Duration) *time.Time { at := time.Now().Add(-d); return &at }
	for name, tc := range map[string]struct {
		trashedAt, lastHandshake *time.Time
		deleted, trashed         bool
	}{
		"not in the trash":              {trashedAt: nil, lastHandshake: ago(5 * time.Hour)},
		"never used, waits":             {trashedAt: ago(time.Minute), trashed: true},
		"used before the trash, waits":  {trashedAt: ago(time.Minute), lastHandshake: ago(time.Hour), trashed: true},
		"used in the trash, restored":   {trashedAt: ago(time.Hour / 2), lastHandshake: ago(time.Minute)},
		"used, restored after the time": {trashedAt: ago(5 * time.Hour), lastHandshake: ago(4 * time.Hour)},
		"never used, deleted":           {trashedAt: ago(2 * time.Hour), deleted: true},
		"used before, deleted":          {trashedAt: ago(2 * time.Hour), lastHandshake: ago(3 * time.Hour), deleted: true},
	} {
		t.Run(name, func(t *testing.T) {
			m, db := newTrashTestManager(t)
			ctx := domain.SetUserInfo(t.Context(), domain.SystemAdminContextUserInfo())
			require.NoError(t, db.Model(&domain.Peer{Identifier: "peer"}).Update("trashed_at", tc.trashedAt).Error)
			require.NoError(t, db.Model(&domain.PeerStatus{PeerId: "peer"}).
				Update("last_handshake", tc.lastHandshake).Error)
			peers, err := m.db.GetInterfacePeers(ctx, "wg0")
			require.NoError(t, err)

			m.checkTrashedPeers(ctx, peers)

			peer, err := m.db.GetPeer(ctx, "peer")
			if tc.deleted {
				require.ErrorIs(t, err, domain.ErrNotFound)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.trashed, peer.IsTrashed())
		})
	}
}

func TestTrashPeer(t *testing.T) {
	m, db := newTrashTestManager(t)
	require.NoError(t, db.Model(&domain.Peer{Identifier: "peer"}).Update("public_key", testPeerPublicKey).Error)
	require.NoError(t, db.Model(&domain.Peer{Identifier: "peer"}).Update("identifier", testPeerPublicKey).Error)
	ctx := domain.SetUserInfo(t.Context(), domain.SystemAdminContextUserInfo())
	stranger := domain.SetUserInfo(t.Context(), &domain.ContextUserInfo{Id: "stranger"})

	require.ErrorIs(t, m.TrashPeer(stranger, testPeerPublicKey), domain.ErrNoPermission)
	require.NoError(t, m.TrashPeer(ctx, testPeerPublicKey))
	require.ErrorIs(t, m.RestorePeer(stranger, testPeerPublicKey), domain.ErrNoPermission)

	// an update, whose peer comes from the API without the field, neither restores the peer nor resets its time
	peer, err := m.db.GetPeer(ctx, testPeerPublicKey)
	require.NoError(t, err)
	require.True(t, peer.IsTrashed())
	peer.TrashedAt = nil
	peer, err = m.UpdatePeer(ctx, peer)
	require.NoError(t, err)
	require.True(t, peer.IsTrashed())

	require.NoError(t, m.RestorePeer(ctx, testPeerPublicKey))
	peer, err = m.db.GetPeer(ctx, testPeerPublicKey)
	require.NoError(t, err)
	require.False(t, peer.IsTrashed())

	m.cfg.Advanced.TrashRetention = 0 // no trash
	require.NoError(t, m.TrashPeer(ctx, testPeerPublicKey))
	_, err = m.db.GetPeer(ctx, testPeerPublicKey)
	require.ErrorIs(t, err, domain.ErrNotFound)
}

type noHandshakeController struct{ statisticsTestController }

func (*noHandshakeController) GetPeers(context.Context, domain.InterfaceIdentifier) ([]domain.PhysicalPeer, error) {
	return []domain.PhysicalPeer{{Identifier: "peer"}}, nil
}

// The kernel forgets the handshakes on a restart. The time a peer was last used must survive that.
func TestCollectPeerDataKeepsLastHandshake(t *testing.T) {
	collector, db, metrics := newStatisticsTestCollector(t)
	collector.bus = statisticsTestBus{publish: func(string, ...any) {}}
	collector.wg.controllers[config.LocalBackendName] = backendInstance{Implementation: &noHandshakeController{}}
	used := time.Now().Add(-time.Hour)
	require.NoError(t, db.Model(&domain.PeerStatus{PeerId: "peer"}).Update("last_handshake", used).Error)

	startStatisticsTestCollector(t, collector, "peer")
	status := receiveStatisticsTest(t, metrics.statuses).(domain.PeerStatus)

	require.NotNil(t, status.LastHandshake)
	require.WithinDuration(t, used, *status.LastHandshake, time.Second)
	require.False(t, status.IsConnected)
}
