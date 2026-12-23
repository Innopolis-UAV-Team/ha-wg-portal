package wireguard

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/h44z/wg-portal/internal/app"
	"github.com/h44z/wg-portal/internal/app/audit"
	"github.com/h44z/wg-portal/internal/config"
	"github.com/h44z/wg-portal/internal/domain"
)

// addressMockDB serves the given peers from every query.
type addressMockDB struct {
	*mockDB
	peers []domain.Peer
	user  domain.User
}

func (f *addressMockDB) GetInterfacePeers(context.Context, domain.InterfaceIdentifier) ([]domain.Peer, error) {
	return f.peers, nil
}

func (f *addressMockDB) GetPeer(_ context.Context, id domain.PeerIdentifier) (*domain.Peer, error) {
	for _, p := range f.peers {
		if p.Identifier == id {
			return &p, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (f *addressMockDB) GetUsedIpsPerSubnet(_ context.Context, subnets []domain.Cidr) (
	map[domain.Cidr][]domain.Cidr, error) {
	used := map[domain.Cidr][]domain.Cidr{}
	for _, p := range f.peers {
		for _, a := range p.Interface.Addresses {
			for _, s := range subnets {
				if s.Contains(a) {
					used[s] = append(used[s], a)
				}
			}
		}
	}
	return used, nil
}

func (f *addressMockDB) GetUser(context.Context, domain.UserIdentifier) (*domain.User, error) {
	return &f.user, nil
}

type recordingBus struct {
	mockBus
	audits []audit.PeerEvent
}

func (b *recordingBus) Publish(topic string, args ...any) {
	if topic == app.TopicAuditPeerChanged {
		b.audits = append(b.audits, args[0].(domain.AuditEventWrapper[audit.PeerEvent]).Event)
	}
}

func addressPeer(id, addr string) domain.Peer {
	cidr, _ := domain.CidrFromString(addr)
	return domain.Peer{
		Identifier: domain.PeerIdentifier(id), DisplayName: "name-" + id, InterfaceIdentifier: "wg0",
		Interface: domain.PeerInterfaceConfig{
			KeyPair: domain.KeyPair{PublicKey: id}, Type: domain.InterfaceTypeClient, Addresses: []domain.Cidr{cidr},
		},
	}
}

func addressManager(peers ...domain.Peer) (Manager, *addressMockDB, *recordingBus, context.Context) {
	ifaceAddr, _ := domain.CidrFromString("10.69.0.1/24")
	db := &addressMockDB{peers: peers, user: domain.User{Identifier: "bob"}, mockDB: &mockDB{iface: &domain.Interface{
		Identifier: "wg0", Type: domain.InterfaceTypeServer, Addresses: []domain.Cidr{ifaceAddr},
		PeerDefNetworkStr: "10.69.0.1/24",
	}}}
	bus := &recordingBus{}
	m := Manager{cfg: &config.Config{}, bus: bus, db: db, wg: &ControllerManager{
		controllers: map[domain.InterfaceBackend]backendInstance{
			config.LocalBackendName: {Implementation: &mockController{}},
		},
	}}
	ctx := domain.SetUserInfo(context.Background(), &domain.ContextUserInfo{Id: "admin", IsAdmin: true})
	return m, db, bus, ctx
}

func TestFreshPeerIp_StaysInSubnet(t *testing.T) {
	var peers []domain.Peer
	for i := 2; i <= 253; i++ {
		peers = append(peers, addressPeer(fmt.Sprint("p", i), fmt.Sprintf("10.69.0.%d/32", i)))
	}
	m, db, _, ctx := addressManager(peers...)

	peer, err := m.PreparePeer(ctx, "wg0")
	require.NoError(t, err)
	assert.Equal(t, "10.69.0.254/32", peer.Interface.AddressStr())

	// full: neither the broadcast address nor 10.69.1.0 of the next subnet
	db.peers = append(db.peers, addressPeer("p254", "10.69.0.254/32"))
	_, err = m.PreparePeer(ctx, "wg0")
	assert.ErrorContains(t, err, "exhausted")

	// a freed address is used again
	db.peers = append(db.peers[:5:5], db.peers[6:]...)
	peer, err = m.PreparePeer(ctx, "wg0")
	require.NoError(t, err)
	assert.Equal(t, "10.69.0.7/32", peer.Interface.AddressStr())
}

func TestPeerAddresses_RejectsDuplicates(t *testing.T) {
	m, _, _, ctx := addressManager(addressPeer("a", "10.69.1.5/32"), addressPeer("b", "10.69.1.6/32"))

	dup := addressPeer("c", "10.69.1.5/32")
	_, err := m.CreatePeer(ctx, &dup)
	assert.ErrorIs(t, err, domain.ErrDuplicateEntry)
	assert.ErrorContains(t, err, "name-a")

	own := addressPeer("c", "10.69.0.1/32")
	_, err = m.CreatePeer(ctx, &own)
	assert.ErrorIs(t, err, domain.ErrDuplicateEntry, "the interface's own address")

	free := addressPeer("c", "10.69.1.7/32")
	_, err = m.CreatePeer(ctx, &free)
	assert.NoError(t, err)

	moved := addressPeer("b", "10.69.1.5/32")
	_, err = m.UpdatePeer(ctx, &moved)
	assert.ErrorIs(t, err, domain.ErrDuplicateEntry)
}

func TestPeerAddresses_ExistingDuplicateStaysEditable(t *testing.T) {
	m, _, _, ctx := addressManager(addressPeer("a", "10.69.1.5/32"), addressPeer("b", "10.69.1.5/32"))

	now := time.Now()
	edited := addressPeer("b", "10.69.1.5/32")
	edited.Disabled = &now
	_, err := m.UpdatePeer(ctx, &edited)
	assert.NoError(t, err)

	rekeyed := addressPeer("b", "10.69.1.6/32") // new key and address in one edit
	rekeyed.Interface.PublicKey = "b2"
	_, err = m.UpdatePeer(ctx, &rekeyed)
	assert.NoError(t, err)
}

func TestTransferPeers(t *testing.T) {
	a := addressPeer("a", "10.69.0.5/32")
	a.UserIdentifier = "alice"
	a.Interface.PrivateKey = "secret"
	m, db, bus, ctx := addressManager(a, addressPeer("b", "10.69.0.6/32"))

	userCtx := domain.SetUserInfo(context.Background(), &domain.ContextUserInfo{Id: "alice"})
	assert.ErrorIs(t, m.TransferPeers(userCtx, "bob", "a"), domain.ErrNoPermission)

	now := time.Now()
	db.user.Disabled = &now
	assert.ErrorIs(t, m.TransferPeers(ctx, "bob", "a"), domain.ErrInvalidData)
	assert.Empty(t, db.savedPeers)

	db.user.Disabled = nil
	require.NoError(t, m.TransferPeers(ctx, "bob", "a", "b"))
	saved := db.savedPeers["a"]
	assert.Equal(t, domain.UserIdentifier("bob"), saved.UserIdentifier)
	assert.Equal(t, "secret", saved.Interface.PrivateKey)
	assert.Equal(t, "10.69.0.5/32", saved.Interface.AddressStr())
	assert.Equal(t, domain.UserIdentifier("bob"), db.savedPeers["b"].UserIdentifier)

	var transfers []domain.UserIdentifier
	for _, e := range bus.audits {
		if e.Action == "transfer" {
			transfers = append(transfers, e.PreviousOwner)
		}
	}
	assert.Equal(t, []domain.UserIdentifier{"alice", ""}, transfers)
}
