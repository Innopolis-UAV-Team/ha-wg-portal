package ha

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/h44z/wg-portal/internal/adapters"
	"github.com/h44z/wg-portal/internal/domain"
	"github.com/h44z/wg-portal/pkg/clientapi"
)

// storedPeers keeps the created peers in the database, as the real peer manager does.
type storedPeers struct {
	fakePeers
	repo *adapters.SqlRepo
}

func (f *storedPeers) CreatePeer(ctx context.Context, p *domain.Peer) (*domain.Peer, error) {
	p.Identifier, p.PresharedKey = "probe", "psk"
	p.Interface.KeyPair.PrivateKey = "key"
	p.Interface.Addresses = []domain.Cidr{{Cidr: "10.0.0.9/32", Addr: "10.0.0.9", NetLength: 32}}
	return p, f.repo.SavePeer(ctx, p.Identifier, func(*domain.Peer) (*domain.Peer, error) { return p, nil })
}

func TestClientProbe(t *testing.T) {
	m, repo, cfg := newTestManager(t)
	ctx := domain.SetUserInfo(context.Background(), domain.SystemAdminContextUserInfo())
	peers := &storedPeers{repo: repo}
	m.peers = peers
	sink := &fakeStatsSink{}
	m.SetStatsSink(sink)
	now := time.Unix(1_000_000, 0)
	m.now = func() time.Time { now = now.Add(statsInterval); return now }
	require.NoError(t, repo.SaveHaNode(ctx, &domain.HaNode{NodeId: "node-a", PublicIp: "203.0.113.10"}))
	for _, id := range []domain.PeerIdentifier{"host", "user"} {
		require.NoError(t, repo.SavePeer(ctx, id, func(*domain.Peer) (*domain.Peer, error) {
			return &domain.Peer{Identifier: id, InterfaceIdentifier: "wg0"}, nil
		}))
	}
	cfg.Statistics.OwnHosts = []string{"host"}
	result := clientapi.ProbeStats{Jumper: "node-a", Transport: "tls", ConnectMs: 5, DownloadBps: 1e30}
	report := &clientapi.Stats{CanProbe: true, Probes: []clientapi.ProbeStats{result, {Jumper: "evil", Transport: "tls"}}}

	assert.Nil(t, m.ClientStats(ctx, "user", "203.0.113.1", report))
	assert.Empty(t, sink.probes, "only our own hosts may report probes")
	assert.Nil(t, m.ClientStats(ctx, "host", "203.0.113.1", &clientapi.Stats{}), "the client cannot probe")

	want := &clientapi.Probe{PrivateKey: "key", PresharedKey: "psk", Address: "10.0.0.9"}
	assert.Equal(t, want, m.ClientStats(ctx, "host", "203.0.113.1", report))
	require.Len(t, sink.probes, 1)
	assert.Equal(t, 10e9, sink.probes[0].DownloadBps)
	probes, err := repo.GetHaProbePeers(ctx)
	require.NoError(t, err)
	assert.Equal(t, []domain.HaProbePeer{{PeerIdentifier: "probe"}}, probes, "never located as a client")

	m.removeStaleClientProbes(ctx)
	assert.Empty(t, peers.deleted)
	cfg.Statistics.OwnHosts = nil
	m.removeStaleClientProbes(ctx)
	m.removeStaleClientProbes(ctx)
	assert.Equal(t, []domain.PeerIdentifier{"probe"}, peers.deleted, "deleted once, with the host off the list")
}
