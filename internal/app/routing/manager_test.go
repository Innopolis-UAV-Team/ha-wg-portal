package routing

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
	"gorm.io/gorm/schema"

	"github.com/h44z/wg-portal/internal/adapters"
	"github.com/h44z/wg-portal/internal/app"
	"github.com/h44z/wg-portal/internal/config"
	"github.com/h44z/wg-portal/internal/domain"
	"github.com/h44z/wg-portal/pkg/routelist"
)

func init() {
	schema.RegisterSerializer("encstr", app.NewGormEncryptedStringSerializer("test-passphrase"))
}

type fakePolicy struct {
	specs  []domain.PolicySpec
	err    error
	usable map[int]bool
	kernel []domain.HaPeerSession
	dns    []uint32 // timeouts of the added DNS entries
}

func (f *fakePolicy) Apply(_ context.Context, s domain.PolicySpec) error {
	f.specs = append(f.specs, s)
	return f.err
}
func (f *fakePolicy) Verify(context.Context, domain.PolicySpec) error { return nil }
func (f *fakePolicy) UsableExitSlots(context.Context) map[int]bool    { return f.usable }
func (f *fakePolicy) KernelSessions(context.Context, []string) ([]domain.HaPeerSession, error) {
	return f.kernel, nil
}
func (f *fakePolicy) AddDnsEntry(_ domain.RoutingListKind, _ netip.Addr, timeout uint32) error {
	f.dns = append(f.dns, timeout)
	return nil
}

type fakeBus struct{ routeUpdates []domain.InterfaceIdentifier }

func (b *fakeBus) Publish(topic string, args ...any) {
	if info, ok := args[0].(domain.RoutingTableInfo); ok && topic == app.TopicRouteUpdate {
		b.routeUpdates = append(b.routeUpdates, info.Interface.Identifier)
	}
}

func (b *fakeBus) Subscribe(string, any) error { return nil }

// peerSaver mimics the WireGuard manager: validate, then save.
type peerSaver struct {
	repo     *adapters.SqlRepo
	validate func(ctx context.Context, p *domain.Peer) error
	updates  []domain.PeerIdentifier
}

func (s *peerSaver) UpdatePeer(ctx context.Context, p *domain.Peer) (*domain.Peer, error) {
	if err := s.validate(ctx, p); err != nil {
		return nil, err
	}
	s.updates = append(s.updates, p.Identifier)
	return p, s.repo.SavePeer(ctx, p.Identifier, func(*domain.Peer) (*domain.Peer, error) { return p, nil })
}

func newTestManager(t *testing.T) (*Manager, *adapters.SqlRepo, *fakePolicy, *peerSaver) {
	t.Helper()
	cfg := &config.Config{}
	cfg.Database = config.DatabaseConfig{Type: config.DatabaseSQLite, DSN: filepath.Join(t.TempDir(), "db.sqlite")}
	db, err := adapters.NewDatabase(cfg.Database)
	require.NoError(t, err)
	repo, err := adapters.NewSqlRepository(db, cfg)
	require.NoError(t, err)
	policy := &fakePolicy{}
	saver := &peerSaver{repo: repo}
	m := NewManager(cfg, &fakeBus{}, repo, saver, policy)
	saver.validate = m.ValidatePeer
	return m, repo, policy, saver
}

func cidrs(s string) []domain.Cidr {
	c, _ := domain.CidrsFromString(s)
	return c
}

func savePeer(t *testing.T, repo *adapters.SqlRepo, id, addr, extra string, mod ...func(p *domain.Peer)) {
	t.Helper()
	p := &domain.Peer{Identifier: domain.PeerIdentifier(id), InterfaceIdentifier: "wg0", DisplayName: id,
		ExtraAllowedIPsStr: extra}
	p.Interface.Addresses = cidrs(addr)
	p.Interface.KeyPair = domain.KeyPair{PrivateKey: "priv-" + id, PublicKey: id}
	for _, fn := range mod {
		fn(p)
	}
	require.NoError(t, repo.SavePeer(context.Background(), p.Identifier,
		func(*domain.Peer) (*domain.Peer, error) { return p, nil }))
}

func peerExtra(t *testing.T, repo *adapters.SqlRepo, id string) string {
	p, err := repo.GetPeer(context.Background(), domain.PeerIdentifier(id))
	require.NoError(t, err)
	return p.ExtraAllowedIPsStr
}

func saveUser(t *testing.T, repo *adapters.SqlRepo, id string, admin bool) {
	t.Helper()
	require.NoError(t, repo.SaveUser(context.Background(), domain.UserIdentifier(id),
		func(*domain.User) (*domain.User, error) {
			return &domain.User{Identifier: domain.UserIdentifier(id), IsAdmin: admin}, nil
		}))
}

func lastSpec(policy *fakePolicy) domain.PolicyInterface {
	return policy.specs[len(policy.specs)-1].Interfaces[0]
}

func TestExitSelectionAndApply(t *testing.T) {
	m, repo, policy, _ := newTestManager(t)
	ctx := domain.SetUserInfo(context.Background(), domain.SystemAdminContextUserInfo())

	require.NoError(t, repo.SaveInterface(ctx, "wg0", func(*domain.Interface) (*domain.Interface, error) {
		return &domain.Interface{Identifier: "wg0", Type: domain.InterfaceTypeServer, Backend: "local",
			Addresses: cidrs("10.11.12.1/24"), ListenPort: 51901, KeyPair: domain.KeyPair{PrivateKey: "srv"}}, nil
	}))
	saveUser(t, repo, "bob", false)
	saveUser(t, repo, "root", true)
	savePeer(t, repo, "client", "10.11.12.2/32", "")
	savePeer(t, repo, "exit-a", "10.11.12.20/32", "", func(p *domain.Peer) { p.UserIdentifier = "root" })
	savePeer(t, repo, "exit-b", "10.11.12.21/32", "192.168.50.0/24", func(p *domain.Peer) { p.PresharedKey = "psk" })
	savePeer(t, repo, "probe", "10.11.12.30/32", "")
	savePeer(t, repo, "site", "10.11.12.50/32", "192.168.60.0/24")
	savePeer(t, repo, "bobs", "10.11.12.40/32", "", func(p *domain.Peer) { p.UserIdentifier = "bob" })
	savePeer(t, repo, "nokey", "10.11.12.41/32", "", func(p *domain.Peer) { p.Interface.PrivateKey = "" })
	require.NoError(t, repo.SaveHaProbePeer(ctx, &domain.HaProbePeer{InterfaceIdentifier: "wg0",
		PeerIdentifier: "probe", ExitPeerIdentifier: "client"}))

	// feature off: zero spec
	require.NoError(t, m.Apply(ctx))
	require.Len(t, policy.specs, 1)
	assert.False(t, policy.specs[0].Enabled())

	// admission: no exit owned by a non-admin, none without a stored private key
	for _, bad := range []domain.PeerIdentifier{"bobs", "nokey"} {
		_, err := m.SetExitCandidates(ctx, "wg0", []domain.ExitCandidate{{PeerIdentifier: bad}})
		assert.True(t, errors.Is(err, domain.ErrInvalidData), bad)
	}
	info, err := m.SetExitCandidates(ctx, "wg0", []domain.ExitCandidate{{PeerIdentifier: "exit-a"},
		{PeerIdentifier: "exit-b"}})
	require.NoError(t, err)
	require.Len(t, info.Candidates, 2)
	assert.Empty(t, info.ActivePeerIdentifier)
	// slot 1 is reserved: its port 51901 is the interface's listen port
	assert.Equal(t, []int{2, 3}, []int{info.Candidates[0].Slot, info.Candidates[1].Slot})

	// later edits of a candidate: no key change, no non-admin owner; an admin owner is fine
	exitA, err := repo.GetPeer(ctx, "exit-a")
	require.NoError(t, err)
	edited := *exitA
	edited.UserIdentifier = "bob"
	assert.True(t, errors.Is(m.ValidatePeer(ctx, &edited), domain.ErrInvalidData))
	edited = *exitA
	edited.Interface.PrivateKey = "other"
	assert.True(t, errors.Is(m.ValidatePeer(ctx, &edited), domain.ErrInvalidData))
	edited = *exitA
	edited.UserIdentifier = ""
	assert.NoError(t, m.ValidatePeer(ctx, &edited))

	// only candidates may carry the default route on an exit-mode interface
	err = m.ValidatePeer(ctx, &domain.Peer{Identifier: "client", InterfaceIdentifier: "wg0",
		ExtraAllowedIPsStr: "0.0.0.0/0"})
	assert.True(t, errors.Is(err, domain.ErrInvalidData))

	info, err = m.SetActiveExit(ctx, "wg0", "exit-a")
	require.NoError(t, err)
	assert.Equal(t, domain.PeerIdentifier("exit-a"), info.ActivePeerIdentifier)
	assert.True(t, info.Candidates[0].IsDefault)
	assert.Equal(t, "", peerExtra(t, repo, "exit-a")) // a standalone server never writes the legacy marker
	_, err = m.SetActiveExit(ctx, "wg0", "client")
	assert.True(t, errors.Is(err, domain.ErrInvalidData))

	// no exit usable here: clients fail closed
	require.NoError(t, m.Apply(ctx))
	assert.Equal(t, domain.PolicyInterface{Name: "wg0", ExitMode: true,
		ProbeSources: []netip.Addr{netip.MustParseAddr("10.11.12.30")}, Table: 0,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.11.12.1/24")}, PrivateKey: "srv",
		PeerNetworks: []netip.Prefix{netip.MustParsePrefix("192.168.60.0/24")}, // exit-b's network is excluded
		Exits: []domain.PolicyExit{
			{Slot: 2, PublicKey: "exit-a", TunnelIps: []netip.Addr{netip.MustParseAddr("10.11.12.20")}},
			{Slot: 3, PublicKey: "exit-b", PresharedKey: "psk", TunnelIps: []netip.Addr{netip.MustParseAddr("10.11.12.21")}},
		},
		DefaultExit: domain.ExitTargetUnreachable}, lastSpec(policy))

	// both usable, the client assigned to exit-b: a 5215 rule for it; a usability change alone re-applies
	policy.usable = map[int]bool{2: true, 3: true}
	require.NoError(t, m.SetClientExit(ctx, "client", "exit-b"))
	assert.True(t, errors.Is(m.SetClientExit(ctx, "client", "probe"), domain.ErrInvalidData))
	require.NoError(t, m.Apply(ctx))
	assert.Equal(t, 2, lastSpec(policy).DefaultExit)
	assert.Equal(t, []domain.PolicyClientExit{{Source: netip.MustParseAddr("10.11.12.2"), Exit: 3}},
		lastSpec(policy).ClientExits)

	// the default exit is down here: everyone goes to exit-b, so the client needs no own rule
	policy.usable = map[int]bool{3: true}
	require.NoError(t, m.Apply(ctx))
	assert.Equal(t, 3, lastSpec(policy).DefaultExit)
	assert.Empty(t, lastSpec(policy).ClientExits)

	require.NoError(t, m.SetClientExit(ctx, "client", domain.ClientExitNone))
	require.NoError(t, m.Apply(ctx))
	assert.Equal(t, []domain.PolicyClientExit{{Source: netip.MustParseAddr("10.11.12.2"), Exit: domain.ExitTargetMain}},
		lastSpec(policy).ClientExits)
	clients, err := m.GetClients(ctx)
	require.NoError(t, err)
	require.Len(t, clients, 1)
	assert.Equal(t, "none", clients[0].Exit)

	// removing a candidate keeps the others' slots, a new one gets the lowest free slot
	info, err = m.SetExitCandidates(ctx, "wg0", []domain.ExitCandidate{{PeerIdentifier: "exit-b"}})
	require.NoError(t, err)
	assert.Equal(t, 3, info.Candidates[0].Slot)
	assert.Empty(t, info.ActivePeerIdentifier) // the default was removed
	info, err = m.SetExitCandidates(ctx, "wg0", []domain.ExitCandidate{{PeerIdentifier: "exit-b"},
		{PeerIdentifier: "exit-a"}})
	require.NoError(t, err)
	assert.Equal(t, []int{3, 2}, []int{info.Candidates[0].Slot, info.Candidates[1].Slot})

	// lists: invalid content is rejected, valid content reaches the spec; blackhole wins for domains
	_, err = m.SaveList(ctx, "", ListRequest{Name: "x", Kind: domain.RoutingListBypass, Content: ptr("not valid!")})
	assert.True(t, errors.Is(err, domain.ErrInvalidData))
	block, err := m.SaveList(ctx, "", ListRequest{Name: "block", Kind: domain.RoutingListBlackhole, Enabled: true,
		Content: ptr("192.0.2.58\nboth.test\n")})
	require.NoError(t, err)
	assert.Equal(t, 2, block.EntryCount)
	_, err = m.SaveList(ctx, "", ListRequest{Name: "bypass", Kind: domain.RoutingListBypass, Enabled: true,
		Content: ptr("192.0.2.57\ndirect.test\nboth.test\n")})
	require.NoError(t, err)

	require.NoError(t, m.Apply(ctx))
	spec := policy.specs[len(policy.specs)-1]
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("192.0.2.58/32")}, spec.Block)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("192.0.2.57/32")}, spec.Bypass)
	kind, _ := m.matcher.Load().Match("www.both.test.")
	assert.Equal(t, domain.RoutingListBlackhole, kind)

	// the clients' lists change nothing on the jumpers
	key := m.listsKey
	_, err = m.SaveList(ctx, "", ListRequest{Name: "direct", Kind: domain.RoutingListDirect, Enabled: true,
		Content: ptr("192.0.2.56\nclient.test\n")})
	require.NoError(t, err)
	require.NoError(t, m.Apply(ctx))
	assert.Equal(t, key, m.listsKey)

	// a blackholed name does not resolve, any other answer passes unchanged
	query := func(name string) []byte {
		raw, err := (&dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{
			{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}).Pack()
		require.NoError(t, err)
		return raw
	}
	var refused dnsmessage.Message
	require.NoError(t, refused.Unpack(m.answer(query("www.both.test."))))
	assert.Equal(t, dnsmessage.RCodeNameError, refused.RCode)
	assert.Equal(t, query("direct.test."), m.answer(query("direct.test.")))

	// disabling a list (content kept) drops its domains and flushes their learned addresses
	_, err = m.SaveList(ctx, block.Id, ListRequest{Name: "block", Kind: domain.RoutingListBlackhole})
	require.NoError(t, err)
	require.NoError(t, m.Apply(ctx))
	spec = policy.specs[len(policy.specs)-1]
	assert.Empty(t, spec.Block)
	assert.Equal(t, []domain.RoutingListKind{domain.RoutingListBlackhole}, spec.FlushDns)
	stored, _ := repo.GetRoutingList(ctx, block.Id)
	assert.Equal(t, "192.0.2.58\nboth.test\n", stored.Content)

	// unchanged DB and usability: nothing is re-applied; a usability change that moves a target is
	_, err = m.SetActiveExit(ctx, "wg0", "exit-a")
	require.NoError(t, err)
	require.NoError(t, m.Apply(ctx))
	assert.Equal(t, 3, lastSpec(policy).DefaultExit) // exit-a (slot 2) is not usable: fall back to exit-b
	n := len(policy.specs)
	require.NoError(t, m.Apply(ctx))
	assert.Len(t, policy.specs, n)
	policy.usable = map[int]bool{2: true}
	require.NoError(t, m.Apply(ctx))
	assert.Len(t, policy.specs, n+1)
	assert.Equal(t, 2, lastSpec(policy).DefaultExit)
}

func TestEffectiveExit(t *testing.T) {
	exits := []exitState{
		{Id: "a", Slot: 1, Default: true, Usable: true},
		{Id: "b", Slot: 2, Usable: true},
		{Id: "c", Slot: 3, Usable: true},
	}
	down := func(ids ...string) []exitState {
		out := slices.Clone(exits)
		for i := range out {
			out[i].Usable = !slices.Contains(ids, out[i].Id)
		}
		return out
	}
	load := map[string]int{"b": 5, "c": 2}
	noDefault := slices.Clone(exits)
	for i := range noDefault {
		noDefault[i].Default = false
	}
	noDefault[1].Usable = false // b
	cases := []struct {
		name  string
		own   string
		exits []exitState
		want  int
	}{
		{"default", "", exits, 1},
		{"assigned", "b", exits, 2},
		{"none", domain.ClientExitNone, down("a", "b", "c"), domain.ExitTargetMain},
		{"assigned down: default", "b", down("b"), 1},
		{"unknown exit: default", "gone", exits, 1},
		{"default down: fewest clients", "", down("a"), 3},
		{"assigned and default down: fewest clients", "c", down("a", "c"), 2},
		{"all down: unreachable", "b", down("a", "b", "c"), domain.ExitTargetUnreachable},
		{"no exits, no default: main", "", nil, domain.ExitTargetMain},
		{"no default exit: main", "", noDefault, domain.ExitTargetMain},
		{"no default exit, assigned down: fewest clients", "b", noDefault[:2], 1},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, effectiveExit(c.own, c.exits, load), c.name)
	}
}

func TestPeerNetworks(t *testing.T) {
	iface := &domain.Interface{Type: domain.InterfaceTypeServer, Addresses: cidrs("10.11.12.1/24,fd00::1/64")}
	peers := []domain.Peer{
		{Identifier: "client", Interface: domain.PeerInterfaceConfig{Addresses: cidrs("10.11.12.2/32,fd00::2/128")}},
		{Identifier: "site", ExtraAllowedIPsStr: "192.168.60.0/24,0.0.0.0/0,::/0,10.11.12.128/25",
			Interface: domain.PeerInterfaceConfig{Addresses: cidrs("10.99.0.2/32")}}, // an address outside the subnet
		{Identifier: "site2", ExtraAllowedIPsStr: "192.168.60.0/24,fd01::/64"},
		{Identifier: "exit", ExtraAllowedIPsStr: "192.168.50.0/24,0.0.0.0/0"},
	}
	got := peerNetworks(iface, peers, []domain.ExitCandidate{{PeerIdentifier: "exit"}})
	var s []string
	for _, p := range got {
		s = append(s, p.String())
	}
	assert.Equal(t, []string{"10.99.0.2/32", "192.168.60.0/24", "fd01::/64"}, s)
}

func TestAddRealms(t *testing.T) {
	iface := &domain.Interface{Identifier: "wg0", Type: domain.InterfaceTypeServer,
		Addresses: cidrs("10.69.0.1/23"), PeerDefNetworkStr: "10.69.0.1/24"}
	peers := []domain.Peer{
		{Identifier: "main", ExtraAllowedIPsStr: "10.42.0.0/24", Interface: domain.PeerInterfaceConfig{Addresses: cidrs("10.69.0.2/32")}},
		{Identifier: "guest", ExtraAllowedIPsStr: "10.43.0.0/24", Interface: domain.PeerInterfaceConfig{Addresses: cidrs("10.69.1.2/32")}},
		{Identifier: "exit", ExtraAllowedIPsStr: "0.0.0.0/0", Interface: domain.PeerInterfaceConfig{Addresses: cidrs("10.69.0.3/32")}},
	}
	nets := func(s string) (res []netip.Prefix) {
		for _, c := range cidrs(s) {
			res = append(res, c.Prefix())
		}
		return res
	}

	spec := domain.PolicySpec{}
	addRealms(&spec, iface, peers, []domain.Realm{{Id: "x", InterfaceIdentifier: "wg1", SubnetsStr: "10.70.0.0/24"}})
	assert.Empty(t, spec.Realms, "a realm of another interface")
	assert.Empty(t, spec.Masquerade, "without realms PostUp masquerades, as before")

	spec = domain.PolicySpec{}
	addRealms(&spec, iface, peers, []domain.Realm{{Id: "g", InterfaceIdentifier: "wg0", SubnetsStr: "10.69.1.0/24"}})
	assert.Equal(t, []domain.PolicyRealm{{Id: "g", Networks: nets("10.43.0.0/24,10.69.1.0/24,10.69.1.2/32")}}, spec.Realms)
	assert.Equal(t, nets("10.69.0.0/24,10.69.1.0/24"), spec.Masquerade)
	assert.Contains(t, spec.VpnNetworks, nets("10.42.0.0/24")[0], "guests must not reach the networks behind main peers")
	assert.NotContains(t, spec.VpnNetworks, nets("0.0.0.0/0")[0], "that would block the internet")
}

func TestAllocateSlots(t *testing.T) {
	used := reservedSlots([]domain.Interface{{ListenPort: 51820}, {ListenPort: 51902}})
	assert.Equal(t, map[int]bool{2: true}, used)
	c := []domain.ExitCandidate{{Slot: 0}, {Slot: 1}, {Slot: 0}}
	require.NoError(t, allocateSlots(c, used))
	assert.Equal(t, []int{3, 1, 4}, []int{c[0].Slot, c[1].Slot, c[2].Slot})

	full := map[int]bool{}
	for i := 1; i <= domain.MaxExitSlot; i++ {
		full[i] = true
	}
	assert.True(t, errors.Is(allocateSlots([]domain.ExitCandidate{{}}, full), domain.ErrInvalidData))
	assert.Equal(t, 0, domain.LowestFree(full, domain.MaxExitSlot))
}

// A peer that got 0.0.0.0/0 before exit nodes existed is reported as detected, and adopting it as a candidate
// re-syncs the routes in the apply loop (HA nodes see no peer change in that case).
func TestDetectedExitAdoption(t *testing.T) {
	m, repo, _, _ := newTestManager(t)
	bus := &fakeBus{}
	m.bus = bus
	ctx := domain.SetUserInfo(context.Background(), domain.SystemAdminContextUserInfo())

	require.NoError(t, repo.SaveInterface(ctx, "wg0", func(*domain.Interface) (*domain.Interface, error) {
		return &domain.Interface{Identifier: "wg0", Type: domain.InterfaceTypeServer, Backend: "local",
			Addresses: cidrs("10.11.12.1/24")}, nil
	}))
	savePeer(t, repo, "client", "10.11.12.2/32", "")
	savePeer(t, repo, "legacy", "10.11.12.20/32", "0.0.0.0/0")

	exits, err := m.GetExits(ctx)
	require.NoError(t, err)
	require.Len(t, exits, 1)
	assert.Empty(t, exits[0].ActivePeerIdentifier)
	assert.Equal(t, []ExitCandidateInfo{{PeerIdentifier: "legacy", DisplayName: "legacy"}}, exits[0].Detected)

	require.NoError(t, m.Apply(ctx))
	assert.Empty(t, bus.routeUpdates) // not in exit mode: nothing to re-sync

	// adopted as a candidate: no longer "detected", it carries no slot or default flag yet
	require.NoError(t, repo.ReplaceExitCandidates(ctx, "wg0", []domain.ExitCandidate{{InterfaceIdentifier: "wg0",
		PeerIdentifier: "legacy"}})) // as replicated to an HA node, without the API
	exits, err = m.GetExits(ctx)
	require.NoError(t, err)
	assert.Empty(t, exits[0].ActivePeerIdentifier)
	assert.Empty(t, exits[0].Detected)

	require.NoError(t, m.Apply(ctx))
	assert.Equal(t, []domain.InterfaceIdentifier{"wg0"}, bus.routeUpdates) // entered exit mode
	require.NoError(t, m.Apply(ctx))
	assert.Len(t, bus.routeUpdates, 1) // unchanged: no second re-sync
}

// The legacy marker makes a candidate the default exit; the coordinator strips it only once every node reports a
// version, a standalone server at once.
func TestExitMigration(t *testing.T) {
	m, repo, policy, _ := newTestManager(t)
	ctx := domain.SetUserInfo(context.Background(), domain.SystemAdminContextUserInfo())
	m.cfg.Ha.Role = config.HaRoleOrchestrator
	require.NoError(t, repo.SaveInterface(ctx, "wg0", func(*domain.Interface) (*domain.Interface, error) {
		return &domain.Interface{Identifier: "wg0", Type: domain.InterfaceTypeServer, Backend: "local",
			Addresses: cidrs("10.11.12.1/24")}, nil
	}))
	savePeer(t, repo, "exit-a", "10.11.12.20/32", "")
	savePeer(t, repo, "legacy", "10.11.12.30/32", "10.9.0.0/24,0.0.0.0/0", func(p *domain.Peer) {
		p.Interface.PrivateKey = "" // fails admission: flagged, but kept
	})
	require.NoError(t, repo.ReplaceExitCandidates(ctx, "wg0", []domain.ExitCandidate{
		{InterfaceIdentifier: "wg0", PeerIdentifier: "exit-a", Slot: 1},
		{InterfaceIdentifier: "wg0", PeerIdentifier: "legacy"}}))
	require.NoError(t, repo.SaveHaNode(ctx, &domain.HaNode{NodeId: "old"}))

	done, err := m.MigrateExits(ctx)
	require.NoError(t, err)
	assert.False(t, done)
	exits, err := m.GetExits(ctx)
	require.NoError(t, err)
	assert.Equal(t, domain.PeerIdentifier("legacy"), exits[0].ActivePeerIdentifier)
	assert.Equal(t, 2, exits[0].Candidates[1].Slot)
	assert.NotEmpty(t, exits[0].Candidates[1].Problem)
	assert.Equal(t, "10.9.0.0/24,0.0.0.0/0", peerExtra(t, repo, "legacy")) // the old node still routes by it

	// while an old node runs, a new default exit moves the marker too
	_, err = m.SetActiveExit(ctx, "wg0", "exit-a")
	require.NoError(t, err)
	assert.Equal(t, "0.0.0.0/0", peerExtra(t, repo, "exit-a"))
	assert.Equal(t, "10.9.0.0/24", peerExtra(t, repo, "legacy"))

	require.NoError(t, repo.TouchHaNodeHeartbeat(ctx, "old", time.Now(), "v2", "", nil))
	done, err = m.MigrateExits(ctx)
	require.NoError(t, err)
	assert.True(t, done)
	assert.Equal(t, "", peerExtra(t, repo, "exit-a"))
	exits, err = m.GetExits(ctx)
	require.NoError(t, err)
	assert.Equal(t, domain.PeerIdentifier("exit-a"), exits[0].ActivePeerIdentifier)

	policy.usable = map[int]bool{1: true}
	require.NoError(t, m.Apply(ctx))
	assert.Equal(t, 1, lastSpec(policy).DefaultExit)
}

func TestExitCandidateLifecycle(t *testing.T) {
	m, repo, _, _ := newTestManager(t)
	ctx := domain.SetUserInfo(context.Background(), domain.SystemAdminContextUserInfo())
	saveIface := func() {
		require.NoError(t, repo.SaveInterface(ctx, "wg0", func(*domain.Interface) (*domain.Interface, error) {
			return &domain.Interface{Identifier: "wg0", Type: domain.InterfaceTypeServer, Backend: "local",
				Addresses: cidrs("10.11.12.1/24")}, nil
		}))
	}
	candidateIds := func() []domain.PeerIdentifier {
		c, err := repo.GetExitCandidates(ctx, "")
		require.NoError(t, err)
		var ids []domain.PeerIdentifier
		for _, x := range c {
			ids = append(ids, x.PeerIdentifier)
		}
		return ids
	}
	saveIface()
	savePeer(t, repo, "exit-a", "10.11.12.20/32", "")
	savePeer(t, repo, "legacy", "10.11.12.30/32", "0.0.0.0/0")
	_, err := m.SetExitCandidates(ctx, "wg0", []domain.ExitCandidate{{PeerIdentifier: "exit-a"}})
	require.NoError(t, err)

	// a peer that had the default route before exit mode stays editable
	require.NoError(t, m.ValidatePeer(ctx, &domain.Peer{Identifier: "legacy", InterfaceIdentifier: "wg0",
		ExtraAllowedIPsStr: "0.0.0.0/0", DisplayName: "renamed"}))

	// key rotation deletes the peer, saves it under the new key, then publishes the identifier change
	require.NoError(t, repo.UpsertClientState(ctx, &domain.ClientState{PeerIdentifier: "exit-a", Exit: "none"}, "exit"))
	require.NoError(t, repo.DeletePeer(ctx, "exit-a"))
	assert.Empty(t, candidateIds()) // the orphan row is ignored
	savePeer(t, repo, "exit-a2", "10.11.12.20/32", "")
	m.handlePeerIdentifierUpdated("exit-a", "exit-a2")
	assert.Equal(t, []domain.PeerIdentifier{"exit-a2"}, candidateIds())
	state, err := repo.GetClientState(ctx, "exit-a2")
	require.NoError(t, err)
	assert.Equal(t, "none", state.Exit)

	// a deleted interface takes its candidates along, a re-created one starts without
	require.NoError(t, repo.DeleteInterface(ctx, "wg0"))
	saveIface()
	savePeer(t, repo, "exit-a2", "10.11.12.20/32", "")
	assert.Empty(t, candidateIds())
}

func TestApplyFailureKeepsOldMatcher(t *testing.T) {
	m, _, policy, _ := newTestManager(t)
	ctx := domain.SetUserInfo(context.Background(), domain.SystemAdminContextUserInfo())
	_, err := m.SaveList(ctx, "", ListRequest{Name: "ads", Kind: domain.RoutingListBlackhole, Enabled: true,
		Content: new("ads.example\n")})
	require.NoError(t, err)

	policy.err = errors.New("no iptables")
	require.Error(t, m.Apply(ctx))
	assert.Nil(t, m.matcher.Load()) // its DNS sets may not exist, so nothing is learned yet

	policy.err = nil
	require.NoError(t, m.Apply(ctx))
	assert.NotNil(t, m.matcher.Load())
}

// Names share addresses: a short answer for one must not end the bypass for clients that cached a longer one.
func TestLearnNeverShortens(t *testing.T) {
	m, _, policy, _ := newTestManager(t)
	now := time.Now()
	m.now = func() time.Time { return now }
	learn := func(timeout uint32) {
		m.learn(domain.RoutingListBypass, []routelist.Hit{{Addr: netip.MustParseAddr("192.0.2.1"), Timeout: timeout}})
	}
	learn(1000)
	now = now.Add(100 * time.Second)
	learn(600) // 900 s are left
	learn(950)
	now = now.Add(2000 * time.Second)
	learn(600) // the old one expired
	assert.Equal(t, []uint32{1000, 900, 950, 600}, policy.dns)
	assert.Len(t, m.learned, 1)
}

func TestMoveExitMarker(t *testing.T) {
	peers := []domain.Peer{
		{Identifier: "a", ExtraAllowedIPsStr: "0.0.0.0/0,::/0"},
		{Identifier: "b", ExtraAllowedIPsStr: "10.0.0.0/24"},
		{Identifier: "c", ExtraAllowedIPsStr: ""},
		{Identifier: "d", ExtraAllowedIPsStr: "not a cidr"},
		{Identifier: "gw", ExtraAllowedIPsStr: "0.0.0.0/0"}, // a site gateway, no candidate: never rewritten
	}
	var candidates []domain.ExitCandidate
	for _, id := range []domain.PeerIdentifier{"a", "b", "c", "d"} {
		candidates = append(candidates, domain.ExitCandidate{PeerIdentifier: id})
	}
	changed := moveExitMarker(peers, candidates, "b", true)
	require.Len(t, changed, 2)
	assert.Equal(t, domain.PeerIdentifier("a"), changed[0].Identifier) // loses first
	assert.Equal(t, "", changed[0].ExtraAllowedIPsStr)
	assert.Equal(t, "10.0.0.0/24,0.0.0.0/0,::/0", changed[1].ExtraAllowedIPsStr)

	changed = moveExitMarker(peers, candidates, "c", false)
	assert.Equal(t, "0.0.0.0/0", changed[len(changed)-1].ExtraAllowedIPsStr) // no ::/0 without IPv6

	changed = moveExitMarker(peers, candidates, "", true)
	require.Len(t, changed, 1)
	assert.Equal(t, domain.PeerIdentifier("a"), changed[0].Identifier)
}

func ptr(s string) *string { return &s }
