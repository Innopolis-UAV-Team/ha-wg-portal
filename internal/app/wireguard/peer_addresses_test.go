package wireguard

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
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
	for _, a := range f.iface.Addresses {
		for _, s := range subnets {
			if s.Contains(a) {
				used[s] = append(used[s], a)
			}
		}
	}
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

// testKey returns a well-formed public key for the name.
func testKey(name string) domain.PeerIdentifier {
	sum := sha256.Sum256([]byte(name))
	return domain.PeerIdentifier(base64.StdEncoding.EncodeToString(sum[:]))
}

func addressPeer(id, addr string) domain.Peer {
	cidr, _ := domain.CidrFromString(addr)
	return domain.Peer{
		Identifier: testKey(id), DisplayName: "name-" + id, InterfaceIdentifier: "wg0",
		Interface: domain.PeerInterfaceConfig{
			KeyPair: domain.KeyPair{PublicKey: string(testKey(id))}, Type: domain.InterfaceTypeClient, Addresses: []domain.Cidr{cidr},
		},
	}
}

func addressManager(peers ...domain.Peer) (Manager, *addressMockDB, *recordingBus, context.Context) {
	ifaceAddr, _ := domain.CidrFromString("10.69.0.1/24")
	db := &addressMockDB{peers: peers, user: domain.User{Identifier: "bob"}, mockDB: &mockDB{iface: &domain.Interface{
		Identifier: "wg0", Type: domain.InterfaceTypeServer, Addresses: []domain.Cidr{ifaceAddr},
		PeerDefNetworkStr: "10.69.0.1/24", PeerDefAllowedIPsStr: "10.69.0.0/24",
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

	// full: another subnet, but not 10.69.1.0/24, where peers already are
	db.peers = append(db.peers, addressPeer("p254", "10.69.0.254/32"), addressPeer("guest", "10.69.1.77/32"))
	peer, err = m.PreparePeer(ctx, "wg0")
	require.NoError(t, err)
	assert.Equal(t, "10.69.2.2/32", peer.Interface.AddressStr())
	assert.Equal(t, "10.69.0.1/24,10.69.2.0/24", db.iface.PeerDefNetworkStr)
	assert.Equal(t, "10.69.0.1/24,10.69.2.1/24", domain.CidrsToString(db.iface.Addresses))
	assert.Equal(t, "10.69.0.0/24,10.69.2.0/24", peer.AllowedIPsStr.GetValue())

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
	rekeyed.Interface.PublicKey = string(testKey("b2"))
	_, err = m.UpdatePeer(ctx, &rekeyed)
	assert.NoError(t, err)
}

func TestTransferPeers(t *testing.T) {
	a := addressPeer("a", "10.69.0.5/32")
	a.UserIdentifier = "alice"
	a.Interface.KeyPair, _ = domain.NewFreshKeypair()
	a.Identifier = domain.PeerIdentifier(a.Interface.PublicKey)
	m, db, bus, ctx := addressManager(a, addressPeer("b", "10.69.0.6/32"))

	userCtx := domain.SetUserInfo(context.Background(), &domain.ContextUserInfo{Id: "alice"})
	assert.ErrorIs(t, m.TransferPeers(userCtx, "bob", a.Identifier), domain.ErrNoPermission)

	now := time.Now()
	db.user.Disabled = &now
	assert.ErrorIs(t, m.TransferPeers(ctx, "bob", a.Identifier), domain.ErrInvalidData)
	assert.Empty(t, db.savedPeers)

	db.user.Disabled = nil
	require.NoError(t, m.TransferPeers(ctx, "bob", a.Identifier, testKey("b")))
	saved := db.savedPeers[a.Identifier]
	assert.Equal(t, domain.UserIdentifier("bob"), saved.UserIdentifier)
	assert.Equal(t, a.Interface.KeyPair, saved.Interface.KeyPair)
	assert.Equal(t, "10.69.0.5/32", saved.Interface.AddressStr())
	assert.Equal(t, domain.UserIdentifier("bob"), db.savedPeers[testKey("b")].UserIdentifier)

	var transfers []domain.UserIdentifier
	for _, e := range bus.audits {
		if e.Action == "transfer" {
			transfers = append(transfers, e.PreviousOwner)
		}
	}
	assert.Equal(t, []domain.UserIdentifier{"alice", ""}, transfers)
}

func (f *addressMockDB) GetAllInterfaces(context.Context) ([]domain.Interface, error) {
	return []domain.Interface{*f.iface}, nil
}

func (f *addressMockDB) GetInterfaceAndPeers(context.Context, domain.InterfaceIdentifier) (*domain.Interface,
	[]domain.Peer, error) {
	return f.iface, f.peers, nil
}

func (f *addressMockDB) SaveInterface(_ context.Context, _ domain.InterfaceIdentifier,
	fn func(*domain.Interface) (*domain.Interface, error)) error {
	in, err := fn(f.iface)
	f.iface = in
	return err
}

func TestRealms(t *testing.T) {
	m, db, _, ctx := addressManager(addressPeer("main", "10.69.0.2/32"), addressPeer("guest", "10.69.1.1/32"))
	// as in production: one large network, also as the default for new peers
	db.iface.Addresses, _ = domain.CidrsFromString("10.69.0.1/23")
	db.iface.PeerDefNetworkStr = "10.69.0.1/23"

	guests, err := m.SaveRealm(ctx, &domain.Realm{Name: "guests", InterfaceIdentifier: "wg0", SubnetsStr: "10.69.1.0/24",
		Users: []domain.UserIdentifier{"bob"}})
	require.NoError(t, err)
	assert.Len(t, db.iface.Addresses, 1, "the interface already covers the subnet")
	partners, err := m.SaveRealm(ctx, &domain.Realm{Name: "partners", InterfaceIdentifier: "wg0"})
	require.NoError(t, err)
	assert.Equal(t, "10.69.2.0/23", partners.SubnetsStr)

	infos, err := m.GetRealms(ctx)
	require.NoError(t, err)
	require.Len(t, infos, 3)
	// .0.3 to .0.255: the interface's /23 has no broadcast address there, and 10.69.1.0/24 belongs to the guests
	assert.Equal(t, []int{1, 253}, []int{infos[0].Peers, infos[0].Free})
	assert.Equal(t, []int{1, 253}, []int{infos[1].Peers, infos[1].Free})

	address := func(p *domain.Peer, err error) string {
		require.NoError(t, err)
		return p.Interface.AddressStr()
	}
	assert.Equal(t, "10.69.0.3/32", address(m.PreparePeer(ctx, "wg0")))
	assert.Equal(t, "10.69.1.2/32", address(m.PrepareRealmPeer(ctx, "wg0", guests.Id)))
	assert.Equal(t, "10.69.2.2/32", address(m.PrepareRealmPeer(ctx, "wg0", partners.Id)))
	created, err := m.CreateMultiplePeers(ctx, "wg0", &domain.PeerCreationRequest{UserIdentifiers: []string{"bob", "eve"}})
	require.NoError(t, err)
	assert.Equal(t, "10.69.1.2/32", created[0].Interface.AddressStr(), "bob is assigned to guests")
	assert.Equal(t, "10.69.0.3/32", created[1].Interface.AddressStr())

	// a split tunnel keeps the route to the realm when the defaults are applied to all peers
	for i := range db.peers {
		db.peers[i].AllowedIPsStr = domain.NewConfigOption("", true)
	}
	require.NoError(t, m.ApplyPeerDefaults(ctx, &domain.Interface{Identifier: "wg0", Type: domain.InterfaceTypeServer,
		PeerDefAllowedIPsStr: "10.0.0.0/16"}))
	for _, p := range db.peers {
		assert.Equal(t, map[string]string{"name-main": "10.0.0.0/16", "name-guest": "10.0.0.0/16,10.69.1.0/24"}[p.DisplayName],
			p.AllowedIPsStr.GetValue())
	}

	// a full default network must not run on into the guests
	for i := 3; i <= 255; i++ {
		db.peers = append(db.peers, addressPeer(fmt.Sprint("p", i), fmt.Sprintf("10.69.0.%d/32", i)))
	}
	assert.Equal(t, "10.69.4.2/32", address(m.PreparePeer(ctx, "wg0")))

	for _, in := range []domain.Realm{
		{Name: "", InterfaceIdentifier: "wg0"},
		{Name: "guests", InterfaceIdentifier: "wg0"},
		{Name: "x", InterfaceIdentifier: "wg0", SubnetsStr: "10.69.1.128/25"},
		{Name: "x", InterfaceIdentifier: "wg0", SubnetsStr: "10.69.0.0/24"},
		{Name: "x", InterfaceIdentifier: "wg0", SubnetsStr: "fd00::/64"},
		{Name: "x", InterfaceIdentifier: "wg0", Users: []domain.UserIdentifier{"bob"}},
	} {
		_, err := m.SaveRealm(ctx, &in)
		assert.ErrorIs(t, err, domain.ErrInvalidData, "%+v", in)
	}

	db.peers = append(db.peers, addressPeer("partner", "10.69.2.2/32"))
	assert.ErrorIs(t, m.DeleteRealm(ctx, partners.Id), domain.ErrInvalidData, "its peer would lose the server address")
	db.peers = db.peers[:len(db.peers)-1]
	require.NoError(t, m.DeleteRealm(ctx, partners.Id))
	assert.Equal(t, "10.69.0.1/23,10.69.4.1/23", domain.CidrsToString(db.iface.Addresses))
	require.NoError(t, m.DeleteRealm(ctx, guests.Id), "undo: its peer was adopted and stays in the interface's /23")
	assert.Equal(t, "10.69.0.1/23,10.69.4.1/23", domain.CidrsToString(db.iface.Addresses))

	user := domain.SetUserInfo(context.Background(), &domain.ContextUserInfo{Id: "bob"})
	_, err = m.SaveRealm(user, &domain.Realm{Name: "x", InterfaceIdentifier: "wg0"})
	assert.ErrorIs(t, err, domain.ErrNoPermission)
	_, err = m.PrepareRealmPeer(user, "wg0", "")
	assert.ErrorIs(t, err, domain.ErrNoPermission)
}
