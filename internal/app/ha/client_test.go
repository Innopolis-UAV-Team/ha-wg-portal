package ha

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/h44z/wg-portal/internal/adapters"
	"github.com/h44z/wg-portal/internal/config"
	"github.com/h44z/wg-portal/internal/domain"
	"github.com/h44z/wg-portal/pkg/clientapi"
)

func saveClientPeer(t *testing.T, repo *adapters.SqlRepo, kp domain.KeyPair, addr string, mod func(*domain.Peer)) {
	t.Helper()
	p := &domain.Peer{Identifier: domain.PeerIdentifier(kp.PublicKey), InterfaceIdentifier: "wg0",
		DisplayName: addr}
	p.Interface.KeyPair = kp
	c, err := domain.CidrFromString(addr)
	require.NoError(t, err)
	p.Interface.Addresses = []domain.Cidr{c}
	if mod != nil {
		mod(p)
	}
	require.NoError(t, repo.SavePeer(context.Background(), p.Identifier,
		func(*domain.Peer) (*domain.Peer, error) { return p, nil }))
}

func TestClientApi(t *testing.T) {
	m, repo, cfg := newTestManager(t)
	ctx := domain.SetUserInfo(context.Background(), domain.SystemAdminContextUserInfo())
	cfg.Ha.CoordinatorIps = []string{"198.51.100.1"}

	require.NoError(t, m.ensureCoordinatorKey(ctx))
	state, err := repo.GetHaState(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, state.CoordinatorPublicKey)
	require.NoError(t, m.ensureCoordinatorKey(ctx)) // a restart keeps the key
	again, err := repo.GetHaState(ctx)
	require.NoError(t, err)
	require.Equal(t, state.CoordinatorPublicKey, again.CoordinatorPublicKey)

	addr, err := domain.CidrFromString("10.11.12.1/24")
	require.NoError(t, err)
	transports := []clientapi.Transport{{Kind: clientapi.TransportAwg, Port: 51801, Awg: map[string]string{"S1": "12"}}}
	require.NoError(t, repo.SaveInterface(ctx, "wg0", func(*domain.Interface) (*domain.Interface, error) {
		return &domain.Interface{Identifier: "wg0", Type: domain.InterfaceTypeServer, ListenPort: 51820,
			PeerDefEndpoint: "vpn.example.com:51821", PeerDefMtu: 1380, Addresses: []domain.Cidr{addr},
			Transports: transports}, nil
	}))
	client, _ := domain.NewFreshKeypair()
	exit, _ := domain.NewFreshKeypair()
	disabled, _ := domain.NewFreshKeypair()
	saveClientPeer(t, repo, client, "10.11.12.2/32", nil)
	saveClientPeer(t, repo, exit, "10.11.12.20/32", func(p *domain.Peer) { p.Interface.Mtu.SetValue(1280) })
	saveClientPeer(t, repo, disabled, "10.11.12.3/32", func(p *domain.Peer) { p.Disabled = new(time.Now()) })
	clientId, exitId := domain.PeerIdentifier(client.PublicKey), domain.PeerIdentifier(exit.PublicKey)
	require.NoError(t, repo.ReplaceExitCandidates(ctx, "wg0",
		[]domain.ExitCandidate{{InterfaceIdentifier: "wg0", PeerIdentifier: exitId, Slot: 3}}))
	require.NoError(t, repo.SaveHaNode(ctx, &domain.HaNode{NodeId: "node-a", PublicIp: "203.0.113.10",
		LastProbeOk: true, Endpoint: "a.vpn.example.com:51821", Draining: true}))
	idx, err := repo.AllocateHaNodeMeshIndex(ctx, "node-a")
	require.NoError(t, err)
	assert.Equal(t, 1, idx)

	// both sides derive the same key
	k, err := m.ClientKey(ctx, clientId)
	require.NoError(t, err)
	want, err := clientapi.DeriveKey(client.PrivateKey, state.CoordinatorPublicKey)
	require.NoError(t, err)
	assert.Equal(t, want, k)
	_, err = m.ClientKey(ctx, domain.PeerIdentifier(disabled.PublicKey))
	assert.True(t, errors.Is(err, domain.ErrNoPermission), err)
	_, err = m.ClientKey(ctx, "unknown")
	assert.True(t, errors.Is(err, domain.ErrNotFound), err)

	// the admin's preferred jumper survives the client's writes
	require.NoError(t, repo.UpsertClientState(ctx,
		&domain.ClientState{PeerIdentifier: clientId, PreferredJumper: "node-a"}, "preferred_jumper"))
	resp, err := m.ClientPoll(ctx, clientId, "1.2.3", "192.0.2.2")
	require.NoError(t, err)
	assert.Equal(t, &clientapi.PollResponse{
		Mode: clientapi.ModeClient,
		Jumpers: []clientapi.Jumper{{NodeId: "node-a", MeshIndex: 1, Ip: "203.0.113.10", Port: 51821,
			Healthy: true, Draining: true, TlsHost: "a.vpn.example.com"}}, // the IP, never the Endpoint name
		Transports:      transports,
		Exits:           []clientapi.Exit{{PeerId: string(exitId), Name: "10.11.12.20/32", TunnelIp: "10.11.12.20"}},
		PreferredJumper: "node-a",
		Mtu:             1380,
		JumperIp:        "10.11.12.1",
		CoordinatorIps:  []string{"198.51.100.1"},
		Subnets:         []string{"10.11.12.0/24"},
		DirectRules:     resp.DirectRules,
	}, resp)
	require.NotEmpty(t, resp.DirectRules) // also without any list: the client must know that nothing is blackholed

	// the direct rules: what is blackholed is not direct, bypass lists and disabled ones are none of the client's business
	for i, l := range []domain.RoutingList{
		{Kind: domain.RoutingListDirect, Enabled: true, Content: "b.test\na.test\nads.blocked.test\n203.0.113.0/24"},
		{Kind: domain.RoutingListDirect, Enabled: true, Content: "a.test"},
		{Kind: domain.RoutingListBlackhole, Enabled: true, Content: "blocked.test\n203.0.113.7"},
		{Kind: domain.RoutingListBypass, Enabled: true, Content: "bypass.test"},
		{Kind: domain.RoutingListDirect, Content: "disabled.test"},
	} {
		l.Id, l.UpdatedAt = string(rune('a'+i)), time.Now()
		require.NoError(t, repo.SaveRoutingList(ctx, &l))
	}
	rules, err := m.ClientDirectRules(ctx)
	require.NoError(t, err)
	assert.Equal(t, &clientapi.DirectRules{Domains: []string{"a.test", "b.test"}, Prefixes: []string{"203.0.113.0/24"},
		Blackhole: []string{"203.0.113.7/32"}}, rules)
	before := resp.DirectRules
	resp, err = m.ClientPoll(ctx, clientId, "1.2.3", "192.0.2.2")
	require.NoError(t, err)
	assert.NotEqual(t, before, resp.DirectRules)
	cs, err := repo.GetClientState(ctx, clientId)
	require.NoError(t, err)
	assert.True(t, cs.Managed)
	assert.Equal(t, "1.2.3", cs.Version)
	assert.NotNil(t, cs.LastPollAt)

	_, err = m.ClientSetExit(ctx, clientId, "not-an-exit")
	assert.True(t, errors.Is(err, domain.ErrInvalidData), err)
	resp, err = m.ClientSetExit(ctx, clientId, string(exitId))
	require.NoError(t, err)
	assert.Equal(t, string(exitId), resp.AssignedExit)
	assert.Equal(t, "node-a", resp.PreferredJumper)
	resp, err = m.ClientSetExit(ctx, clientId, domain.ClientExitNone)
	require.NoError(t, err)
	assert.Equal(t, domain.ClientExitNone, resp.AssignedExit)
	cs, err = repo.GetClientState(ctx, clientId)
	require.NoError(t, err)
	assert.True(t, cs.Managed) // set exit keeps the poll fields

	// the client chooses its node; set jumper keeps the exit
	_, err = m.ClientSetJumper(ctx, clientId, "no-such-node")
	assert.True(t, errors.Is(err, domain.ErrInvalidData), err)
	resp, err = m.ClientSetJumper(ctx, clientId, "")
	require.NoError(t, err)
	assert.Equal(t, "", resp.PreferredJumper)
	assert.Equal(t, domain.ClientExitNone, resp.AssignedExit)
	resp, err = m.ClientSetJumper(ctx, clientId, "node-a")
	require.NoError(t, err)
	assert.Equal(t, "node-a", resp.PreferredJumper)

	// the exit's poll records its source IP and makes it healthy
	resp, err = m.ClientPoll(ctx, exitId, "", "198.51.100.20")
	require.NoError(t, err)
	assert.Equal(t, clientapi.ModeExit, resp.Mode)
	assert.Equal(t, 1280, resp.Mtu) // the peer's own MTU wins
	assert.Equal(t, 51903, resp.ExitPort)
	assert.Equal(t, "10.11.12.20", resp.TunnelIp)
	assert.True(t, resp.Exits[0].Healthy)
	candidates, err := repo.GetExitCandidates(ctx, "wg0")
	require.NoError(t, err)
	assert.Equal(t, "198.51.100.20", candidates[0].EgressIp)
	m.now = func() time.Time { return time.Now().Add(domain.ExitPollFresh + time.Second) }
	resp, err = m.ClientPoll(ctx, clientId, "", "192.0.2.2")
	require.NoError(t, err)
	assert.False(t, resp.Exits[0].Healthy)
	candidates, err = repo.GetExitCandidates(ctx, "wg0")
	require.NoError(t, err)
	assert.Equal(t, "198.51.100.20", candidates[0].EgressIp) // a client's poll changes no exit

	// a standalone server is a cluster of one jumper
	cfg.Ha.Role, cfg.Ha.NodeId = config.HaRoleStandalone, "solo"
	resp, err = m.ClientPoll(ctx, clientId, "", "")
	require.NoError(t, err)
	assert.Equal(t, []clientapi.Jumper{{NodeId: "solo", MeshIndex: 1, Ip: "198.51.100.1", Port: 51821,
		Healthy: true}}, resp.Jumpers)
}

// Mesh indexes: the lowest free one, kept once allocated.
func TestAllocateMeshIndex(t *testing.T) {
	_, repo, _ := newTestManager(t)
	ctx := context.Background()
	for _, id := range []string{"a", "b", "c"} {
		require.NoError(t, repo.SaveHaNode(ctx, &domain.HaNode{NodeId: id}))
	}
	for _, want := range []struct {
		id  string
		idx int
	}{{"a", 1}, {"b", 2}, {"a", 1}} {
		idx, err := repo.AllocateHaNodeMeshIndex(ctx, want.id)
		require.NoError(t, err)
		assert.Equal(t, want.idx, idx, want.id)
	}
	require.NoError(t, repo.DeleteHaNode(ctx, "a"))
	idx, err := repo.AllocateHaNodeMeshIndex(ctx, "c")
	require.NoError(t, err)
	assert.Equal(t, 1, idx) // a's index is free again
	_, err = repo.AllocateHaNodeMeshIndex(ctx, "unknown")
	assert.True(t, errors.Is(err, domain.ErrNotFound), err)
}

func TestClientDnsQuery(t *testing.T) {
	m, repo, cfg := newTestManager(t)
	ctx := domain.SetUserInfo(context.Background(), domain.SystemAdminContextUserInfo())
	require.NoError(t, repo.RegisterHaNode(ctx, &domain.HaNode{NodeId: "node-a", PublicIp: "203.0.113.7"}))

	ln, err := net.Listen("tcp", "127.0.0.1:0") // a DNS upstream over TCP that echoes the query
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			var size uint16
			_ = binary.Read(c, binary.BigEndian, &size)
			msg := make([]byte, size)
			_, _ = io.ReadFull(c, msg)
			_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, size), msg...))
			_ = c.Close()
		}
	}()
	cfg.Ha.DohUpstream = ln.Addr().String()
	now := time.Now()
	m.now = func() time.Time { return now }

	_, err = m.ClientDnsQuery(ctx, "198.51.100.9", []byte("q"))
	require.ErrorIs(t, err, domain.ErrNoPermission)
	resp, err := m.ClientDnsQuery(ctx, "203.0.113.7", []byte("q"))
	require.NoError(t, err)
	assert.Equal(t, "q", string(resp))

	// a node that just joined is let in after at most a second, a removed one is cached for up to 30 s
	require.NoError(t, repo.RegisterHaNode(ctx, &domain.HaNode{NodeId: "node-b", PublicIp: "198.51.100.9"}))
	_, err = m.ClientDnsQuery(ctx, "198.51.100.9", []byte("q"))
	require.ErrorIs(t, err, domain.ErrNoPermission)
	now = now.Add(2 * time.Second)
	_, err = m.ClientDnsQuery(ctx, "198.51.100.9", []byte("q"))
	require.NoError(t, err)
}
