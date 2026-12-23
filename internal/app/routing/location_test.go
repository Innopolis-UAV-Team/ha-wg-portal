package routing

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/h44z/wg-portal/internal/config"
	"github.com/h44z/wg-portal/internal/domain"
)

func TestMeshGateAndLocation(t *testing.T) {
	m, repo, policy, _ := newTestManager(t)
	ctx := domain.SetUserInfo(context.Background(), domain.SystemAdminContextUserInfo())
	m.cfg.Ha.Role, m.cfg.Ha.NodeId = config.HaRoleNode, "a"
	m.cfg.Backend.ReKeyTimeoutInterval = 180 * time.Second
	m.SetMeshKey("mesh-key-a")
	m.SetEndpointResolver(func(ep string) (string, string) { return "real-" + ep, "awg" })
	require.NoError(t, repo.SaveInterface(ctx, "wg0", func(*domain.Interface) (*domain.Interface, error) {
		return &domain.Interface{Identifier: "wg0", Type: domain.InterfaceTypeServer, Backend: "local",
			Addresses: cidrs("10.11.12.1/24")}, nil
	}))
	savePeer(t, repo, "c1", "10.11.12.2/32", "")
	savePeer(t, repo, "c2", "10.11.12.3/32", "192.168.60.0/24")
	savePeer(t, repo, "exit-a", "10.11.12.20/32", "")
	savePeer(t, repo, "probe", "10.11.12.30/32", "")
	require.NoError(t, repo.SaveHaProbePeer(ctx, &domain.HaProbePeer{InterfaceIdentifier: "wg0",
		PeerIdentifier: "probe"}))
	idx := func(i int) *int { return &i }
	saveNode := func(n domain.HaNode) { require.NoError(t, repo.SaveHaNode(ctx, &n)) }
	saveNode(domain.HaNode{NodeId: "a", PublicIp: "192.168.77.11", MeshIndex: idx(1), MeshPublicKey: "pub-a"})

	// gate: one jumper, no exits and no lists keep the feature off
	require.NoError(t, m.Apply(ctx))
	assert.False(t, policy.specs[len(policy.specs)-1].Enabled())

	saveNode(domain.HaNode{NodeId: "b", PublicIp: "192.168.77.12", MeshIndex: idx(2), MeshPublicKey: "pub-b"})
	saveNode(domain.HaNode{NodeId: "c", PublicIp: "192.168.77.13", MeshIndex: idx(3)}) // no key yet: no link
	saveNode(domain.HaNode{NodeId: "d", PublicIp: "192.168.77.14"})                    // no mesh index
	require.NoError(t, m.Apply(ctx))
	spec := policy.specs[len(policy.specs)-1]
	assert.True(t, spec.Mesh && spec.HasOverlay())
	assert.Equal(t, 1, spec.MeshIndex)
	assert.Equal(t, "mesh-key-a", spec.MeshKey)
	assert.Equal(t, []domain.PolicyMeshLink{{Index: 2, PublicKey: "pub-b", Ip: "192.168.77.12"}}, spec.MeshLinks)
	assert.Empty(t, spec.Interfaces[0].MeshRoutes)
	// b's heartbeat says that its version disguises the mesh
	require.NoError(t, repo.TouchHaNodeHeartbeat(ctx, "b", time.Now(), "v", "pub-b", nil))
	require.NoError(t, m.Apply(ctx))
	assert.True(t, policy.specs[len(policy.specs)-1].MeshLinks[0].Awg)
	require.NoError(t, repo.ReplaceExitCandidates(ctx, "wg0", []domain.ExitCandidate{{InterfaceIdentifier: "wg0",
		PeerIdentifier: "exit-a", Slot: 1}}))

	now := time.Now()
	ago := func(d time.Duration) *time.Time { v := now.Add(-d); return &v }
	require.NoError(t, repo.SyncHaPeerSessions(ctx, "a", []domain.HaPeerSession{
		{NodeId: "a", PeerIdentifier: "gone", LastHandshake: ago(time.Second), UpdatedAt: now}}))
	require.NoError(t, repo.SyncHaPeerSessions(ctx, "b", []domain.HaPeerSession{
		{NodeId: "b", PeerIdentifier: "c2", LastHandshake: ago(time.Second), UpdatedAt: now},
		{NodeId: "b", PeerIdentifier: "c1", LastHandshake: ago(time.Minute), UpdatedAt: now},
		{NodeId: "b", PeerIdentifier: "probe", LastHandshake: ago(0), UpdatedAt: now}}))
	require.NoError(t, repo.SyncHaPeerSessions(ctx, "c", []domain.HaPeerSession{ // c stopped reporting
		{NodeId: "c", PeerIdentifier: "c2", LastHandshake: ago(0), UpdatedAt: now.Add(-time.Hour)}}))
	policy.kernel = []domain.HaPeerSession{
		{PeerIdentifier: "c1", LastHandshake: ago(2 * time.Second), BytesReceived: 7},
		{PeerIdentifier: "c2", LastHandshake: ago(time.Hour)},                   // older than the rekey timeout
		{PeerIdentifier: "exit-a", LastHandshake: ago(10 * time.Second)},        // wg0 ...
		{PeerIdentifier: "exit-a", LastHandshake: ago(time.Second)},             // ... and wgx1: the freshest
		{PeerIdentifier: "probe", LastHandshake: ago(0), Endpoint: "1.2.3.4:5"}, // never located
	}
	require.NoError(t, m.locate(ctx))

	rows, err := repo.GetHaPeerSessions(ctx, "a")
	require.NoError(t, err)
	got := map[domain.PeerIdentifier]domain.HaPeerSession{}
	for _, r := range rows {
		got[r.PeerIdentifier] = r
	}
	assert.Len(t, got, 3, "upserted c1, exit-a and probe; deleted gone; skipped the stale c2")
	assert.EqualValues(t, 7, got["c1"].BytesReceived)
	assert.Equal(t, "real-1.2.3.4:5 awg", got["probe"].Endpoint+" "+got["probe"].Transport, "resolved behind a transport")
	assert.WithinDuration(t, *ago(time.Second), *got["exit-a"].LastHandshake, time.Millisecond)
	assert.Equal(t, map[domain.PeerIdentifier]string{"c2": "b"}, m.locations, "c1 stays local, b's handshake is older")
	assert.Len(t, m.kick, 1, "a location change triggers an apply")

	// the next tick refreshes the rows in place, unchanged locations kick nothing
	<-m.kick
	policy.kernel[0].BytesReceived = 9
	require.NoError(t, m.locate(ctx))
	rows, err = repo.GetHaPeerSessions(ctx, "a")
	require.NoError(t, err)
	assert.Len(t, rows, 3)
	assert.Empty(t, m.kick)

	require.NoError(t, m.Apply(ctx))
	assert.Equal(t, []domain.PolicyMeshRoute{
		{Dst: netip.MustParsePrefix("10.11.12.3/32"), Mesh: 2},
		{Dst: netip.MustParsePrefix("192.168.60.0/24"), Mesh: 2},
	}, lastSpec(policy).MeshRoutes)

	// kernel-newer guard: c2 just roamed here, before b's row ages
	policy.kernel[1].LastHandshake = ago(0)
	require.NoError(t, m.locate(ctx))
	assert.Empty(t, m.locations)
	require.NoError(t, m.Apply(ctx))
	assert.Empty(t, lastSpec(policy).MeshRoutes)

	// statistics by location: peers located here are written here, peers located nowhere by the stats leader
	assert.True(t, m.WritesPeerStats("c2"))
	assert.False(t, m.WritesPeerStats("nowhere"))
	assert.False(t, m.WritesInterfaceStats(), "a has no heartbeat, so it is no leader")
	m.cfg.Ha.HeartbeatTimeout = time.Minute
	saveNode(domain.HaNode{NodeId: "a", PublicIp: "192.168.77.11", MeshIndex: idx(1), MeshPublicKey: "pub-a",
		LastHeartbeat: &now})
	policy.kernel[1].LastHandshake = ago(time.Hour) // c2 is on b again
	require.NoError(t, m.locate(ctx))
	assert.True(t, m.WritesPeerStats("nowhere"))
	assert.True(t, m.WritesInterfaceStats())
	assert.True(t, m.WritesPeerStats("c1"))
	assert.False(t, m.WritesPeerStats("c2"), "b writes the peers located on b, even with a as leader")
}

// Session freshness follows when a node's rows change, not its clock: b is an hour behind and alive, c an hour
// ahead and dead.
func TestFreshSessionsSkewedClocks(t *testing.T) {
	m, _, _, _ := newTestManager(t)
	now := time.Now()
	rows := func(b, c time.Time) []domain.HaPeerSession {
		return []domain.HaPeerSession{{NodeId: "b", PeerIdentifier: "p1", UpdatedAt: b},
			{NodeId: "c", PeerIdentifier: "p2", UpdatedAt: c}}
	}
	cAt := now.Add(time.Hour)
	m.freshSessions(rows(now.Add(-time.Hour), cAt), now)
	for range 4 {
		now = now.Add(domain.LocationInterval)
		m.freshSessions(rows(now.Add(-time.Hour), cAt), now)
	}
	got := m.freshSessions(rows(now.Add(-time.Hour), cAt), now)
	require.Len(t, got, 1)
	assert.Equal(t, "b", got[0].NodeId)
	assert.True(t, m.skewWarned, "b's offset is logged")
}
