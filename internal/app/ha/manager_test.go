package ha

import (
	"slices"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm/schema"

	"github.com/h44z/wg-portal/internal/adapters"
	"github.com/h44z/wg-portal/internal/app"
	"github.com/h44z/wg-portal/internal/config"
	"github.com/h44z/wg-portal/internal/domain"
	"github.com/h44z/wg-portal/pkg/clientapi"
)

func init() {
	schema.RegisterSerializer("encstr", app.NewGormEncryptedStringSerializer("test-passphrase"))
}

func newTestManager(t *testing.T) (*Manager, *adapters.SqlRepo, *config.Config) {
	t.Helper()
	cfg := &config.Config{}
	cfg.Database = config.DatabaseConfig{Type: config.DatabaseSQLite, DSN: filepath.Join(t.TempDir(), "db.sqlite")}
	db, err := adapters.NewDatabase(cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	repo, err := adapters.NewSqlRepository(db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Database.DSN = "wgportal:secret@tcp(mariadb:3306)/wgportal?parseTime=true" // what nodes get rewritten
	cfg.Database.EncryptionPassphrase = "test-passphrase"
	cfg.Ha = config.HaConfig{Role: config.HaRoleOrchestrator, NodeId: "orch", PublicIp: "198.51.100.1",
		DataDir: t.TempDir(), Galera: config.HaGaleraConfig{ClusterName: "test"}}
	return NewManager(cfg, repo, nil), repo, cfg
}

func TestRegister(t *testing.T) {
	m, repo, cfg := newTestManager(t)
	ctx := domain.SetUserInfo(context.Background(), domain.SystemAdminContextUserInfo())

	caCert, caKey, err := NewCa("test")
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveHaState(ctx, func(s *domain.HaState) error {
		s.CaCertPem, s.CaKeyPem = caCert, caKey
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	token, err := m.CreateJoinToken(ctx, time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}

	req := RegisterRequest{NodeId: "node-a", PublicIp: "203.0.113.10"}
	if _, err := m.Register(ctx, "wrong", req); !errors.Is(err, ErrInvalidJoinToken) {
		t.Fatalf("wrong token: got %v", err)
	}
	// an orchestrator misconfiguration must not use up the token
	dsn := cfg.Database.DSN
	cfg.Database.DSN = "not a dsn"
	if _, err := m.Register(ctx, token, req); err == nil || errors.Is(err, ErrInvalidJoinToken) {
		t.Fatalf("expected dsn error, got %v", err)
	}
	cfg.Database.DSN = dsn
	resp, err := m.Register(ctx, token, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Register(ctx, token, req); !errors.Is(err, ErrInvalidJoinToken) {
		t.Fatalf("used up token: got %v", err)
	}

	// certificate is signed by the cluster CA, the CA key is not leaked
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(resp.CaCert))
	block, _ := pem.Decode([]byte(resp.Cert))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("node cert does not verify: %v", err)
	}
	raw, _ := json.Marshal(resp)
	if strings.Contains(string(raw), "PRIVATE KEY") && strings.Contains(string(raw), strings.TrimSpace(caKey)) {
		t.Fatal("response leaks the CA key")
	}

	if resp.DatabaseDsn != "wgportal:secret@tcp(127.0.0.1:3306)/wgportal?parseTime=true" {
		t.Fatalf("unexpected dsn %q", resp.DatabaseDsn)
	}
	if strings.Join(resp.ClusterAddresses, ",") != "198.51.100.1,203.0.113.10" {
		t.Fatalf("unexpected members %v", resp.ClusterAddresses)
	}
	members, _ := os.ReadFile(membersFile(cfg.Ha.DataDir))
	if strings.Fields(string(members))[1] != "203.0.113.10" {
		t.Fatalf("members file not updated: %q", members)
	}
	if cnf, _ := os.ReadFile(filepath.Join(cfg.Ha.DataDir, "galera.cnf")); !strings.Contains(string(cnf),
		"wsrep_cluster_address=gcomm://203.0.113.10\n") {
		t.Fatalf("galera.cnf not updated: %q", cnf)
	}

	// CA key survives the encrypted round trip
	state, _ := repo.GetHaState(ctx)
	if state.CaKeyPem != caKey {
		t.Fatal("CA key not stored/decrypted correctly")
	}

	// expired token
	expired, _ := m.CreateJoinToken(ctx, -time.Minute, 1)
	if _, err := m.Register(ctx, expired, req); !errors.Is(err, ErrInvalidJoinToken) {
		t.Fatalf("expired token: got %v", err)
	}

	// re-registering a known node id (reinstall) only updates its IP and registration time
	if err := m.SetNode(ctx, "node-a", "a.vpn.example.com:51820", nil, nil, true, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.AllocateHaNodeMeshIndex(ctx, "node-a"); err != nil {
		t.Fatal(err)
	}
	if err := repo.TouchHaNodeHeartbeat(ctx, "node-a", time.Now(), "v", "meshkey", nil); err != nil {
		t.Fatal(err)
	}
	again, _ := m.CreateJoinToken(ctx, time.Hour, 1)
	if _, err := m.Register(ctx, again, RegisterRequest{NodeId: "node-a", PublicIp: "203.0.113.11"}); err != nil {
		t.Fatal(err)
	}
	n, err := repo.GetHaNode(ctx, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	if n.PublicIp != "203.0.113.11" || !n.Draining || n.Endpoint != "a.vpn.example.com:51820" ||
		n.MeshIndex == nil || n.MeshPublicKey != "meshkey" || n.LastHeartbeat == nil || !n.EnforcesRealms() {
		t.Fatalf("re-registration overwrote the node: %+v", n)
	}
}

// MariaDB never reads the CA key, so it is 0600, also when an export overwrites a 0640 one of an older version.
func TestExportCaKeyMode(t *testing.T) {
	_, repo, _ := newTestManager(t)
	ctx := domain.SetUserInfo(context.Background(), domain.SystemAdminContextUserInfo())
	if err := repo.SaveHaState(ctx, func(s *domain.HaState) error {
		s.CaCertPem, s.CaKeyPem = "cert", "key"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(caKeyFile(dir), []byte("old"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := ExportCa(ctx, repo, dir); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(caKeyFile(dir))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("ca-key.pem must be 0600: %v %v", info, err)
	}
	if cert, _ := os.ReadFile(caCertFile(dir)); string(cert) != "cert" {
		t.Fatalf("ca.pem not written: %q", cert)
	}
}

func TestNodeRefreshesMembers(t *testing.T) {
	m, repo, cfg := newTestManager(t)
	cfg.Ha.Role, cfg.Ha.NodeId, cfg.Ha.PublicIp = config.HaRoleNode, "a", "203.0.113.1"
	ctx := domain.SetUserInfo(context.Background(), domain.SystemAdminContextUserInfo())
	// node a joined when only the orchestrator existed; node b joined later
	if err := writeMembers(cfg.Ha.DataDir, []string{"198.51.100.1", "203.0.113.1"}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []domain.HaNode{{NodeId: "a", PublicIp: "203.0.113.1"}, {NodeId: "b", PublicIp: "203.0.113.2"}} {
		if err := repo.SaveHaNode(ctx, &n); err != nil {
			t.Fatal(err)
		}
	}

	m.heartbeat(ctx)

	if members, _ := readMembers(cfg.Ha.DataDir); strings.Join(members, ",") != "198.51.100.1,203.0.113.1,203.0.113.2" {
		t.Fatalf("members not refreshed: %v", members)
	}
	cnf, _ := os.ReadFile(filepath.Join(cfg.Ha.DataDir, "galera.cnf"))
	if !strings.Contains(string(cnf), "wsrep_cluster_address=gcomm://198.51.100.1,203.0.113.2\n") {
		t.Fatalf("galera.cnf not refreshed: %q", cnf)
	}
}

func TestGetStatus_ConnectedPeers(t *testing.T) {
	m, repo, cfg := newTestManager(t)
	ctx := domain.SetUserInfo(context.Background(), domain.SystemAdminContextUserInfo())
	cfg.Statistics.DataCollectionInterval = time.Minute
	cfg.Backend.ReKeyTimeoutInterval = 3 * time.Minute
	now := time.Now()
	old := now.Add(-time.Hour)
	if err := repo.SaveHaProbePeer(ctx, &domain.HaProbePeer{InterfaceIdentifier: "wg0", PeerIdentifier: "probe",
		ExitPeerIdentifier: "exit-probe"}); err != nil {
		t.Fatal(err)
	}
	for node, peers := range map[string][]domain.PeerIdentifier{"a": {"p1", "probe", "exit-probe"}, "b": {"p2"}} {
		var sessions []domain.HaPeerSession
		for _, p := range peers {
			sessions = append(sessions, domain.HaPeerSession{NodeId: node, PeerIdentifier: p, LastHandshake: &now,
				UpdatedAt: now})
		}
		if err := repo.ReplaceHaPeerSessions(ctx, node, sessions); err != nil {
			t.Fatal(err)
		}
	}
	// node c stopped reporting
	if err := repo.ReplaceHaPeerSessions(ctx, "c", []domain.HaPeerSession{
		{NodeId: "c", PeerIdentifier: "p3", LastHandshake: &old, UpdatedAt: old}}); err != nil {
		t.Fatal(err)
	}

	s, err := m.GetStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s.ConnectedPeers["a"] != 1 || s.ConnectedPeers["b"] != 1 || s.ConnectedPeers["c"] != 0 {
		t.Fatalf("unexpected connected peers %v", s.ConnectedPeers)
	}

	cfg.Ha.HeartbeatTimeout = time.Minute
	for id, beat := range map[string]*time.Time{"a": &now, "c": &old, "d": nil} {
		if err := repo.SaveHaNode(ctx, &domain.HaNode{NodeId: id, LastHeartbeat: beat}); err != nil {
			t.Fatal(err)
		}
	}
	health, err := m.Health(ctx)
	if err != nil || len(health.Nodes) != 3 {
		t.Fatalf("got %+v %v", health, err)
	}
	for _, n := range health.Nodes {
		if isA := n.NodeId == "a"; n.Up != isA || (n.ConnectedPeers == 1) != isA {
			t.Errorf("node %s: up %v, %d peers", n.NodeId, n.Up, n.ConnectedPeers)
		}
	}

	if err := repo.SaveHaNode(ctx, &domain.HaNode{NodeId: "b", Draining: true}); err != nil {
		t.Fatal(err)
	}
	if err := m.RemoveNode(ctx, "b"); err != nil {
		t.Fatal(err)
	}
	if left, _ := repo.GetHaPeerSessions(ctx, "b"); len(left) != 0 {
		t.Fatalf("sessions of the removed node must be deleted, got %v", left)
	}
}

func TestNodeMeshKey(t *testing.T) {
	m, repo, cfg := newTestManager(t)
	cfg.Ha.Role, cfg.Ha.NodeId, cfg.Ha.HeartbeatInterval = config.HaRoleNode, "a", time.Hour
	ctx, cancel := context.WithCancel(domain.SetUserInfo(context.Background(), domain.SystemAdminContextUserInfo()))
	defer cancel()
	if err := repo.SaveHaNode(ctx, &domain.HaNode{NodeId: "a", PublicIp: "203.0.113.1"}); err != nil {
		t.Fatal(err)
	}
	m.StartBackgroundJobs(ctx)
	cancel()
	info, err := os.Stat(meshKeyFile(cfg.Ha.DataDir))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mesh.key must exist with mode 600: %v %v", info, err)
	}
	again, err := ensureMeshKey(cfg.Ha.DataDir) // the next start reuses it
	if err != nil || again.String() != m.MeshPrivateKey() {
		t.Fatalf("mesh key changed: %v", err)
	}

	m.heartbeat(context.Background())
	node, err := repo.GetHaNode(context.Background(), "a")
	if err != nil || node.MeshPublicKey != again.PublicKey().String() {
		t.Fatalf("heartbeat must publish the mesh public key: %+v %v", node, err)
	}

	// the link states survive the round trip through the database; a failed read keeps the heartbeat going
	for _, id := range []string{"b", "c"} {
		if err := repo.SaveHaNode(context.Background(), &domain.HaNode{NodeId: id, MeshPublicKey: id}); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.AllocateHaNodeMeshIndex(context.Background(), id); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Ha.HeartbeatTimeout = time.Minute
	states := func() (got []domain.MeshLinkState) {
		m.heartbeat(context.Background())
		s, err := m.GetStatus(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range s.Mesh {
			got = append(got, l.State)
		}
		return got
	}
	m.SetMeshReader(func() (map[int]time.Time, error) { return map[int]time.Time{2: time.Now(), 3: {}}, nil })
	if got := states(); !slices.Equal(got, []domain.MeshLinkState{"up", "down", "unknown"}) { // a-b, a-c, b-c
		t.Fatalf("got %v", got)
	}
	m.SetMeshReader(func() (map[int]time.Time, error) { return nil, errors.New("no kernel") })
	if got := states(); !slices.Equal(got, []domain.MeshLinkState{"unknown", "unknown", "unknown"}) {
		t.Fatalf("got %v", got)
	}
}

// Draining: an admin setting next to the node's own columns; only a draining node can be removed.
func TestSetNodeAndRemove(t *testing.T) {
	m, repo, _ := newTestManager(t)
	ctx := domain.SetUserInfo(context.Background(), domain.SystemAdminContextUserInfo())
	if err := repo.SaveHaNode(ctx, &domain.HaNode{NodeId: "a", PublicIp: "203.0.113.1"}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"a.vpn.example.com", ":51820", "a.vpn.example.com:0", "a.vpn.example.com:x"} {
		if err := m.SetNode(ctx, "a", bad, nil, nil, false, "test"); !errors.Is(err, domain.ErrInvalidData) {
			t.Fatalf("%q: got %v", bad, err)
		}
	}
	ip, name, auto := "203.0.113.1", "www.example.com", ""
	if err := m.SetNode(ctx, "a", "", &ip, nil, false, "test"); !errors.Is(err, domain.ErrInvalidData) {
		t.Fatalf("an IP as TLS host: got %v", err)
	}
	for _, c := range []struct {
		tlsHost *string
		want    string
	}{{&name, name}, {nil, name}, {&auto, "a.vpn.example.com"}} { // nil = an API client that does not know the field
		if err := m.SetNode(ctx, "a", "a.vpn.example.com:51820", c.tlsHost, nil, false, "test"); err != nil {
			t.Fatal(err)
		}
		if n, err := repo.GetHaNode(ctx, "a"); err != nil || n.EffectiveTlsHost() != c.want {
			t.Fatalf("want TLS host %q, got %+v %v", c.want, n, err)
		}
	}
	for _, bad := range [][]string{{"203.0.113.1"}, {"198.51.100.1", "198.51.100.1"}, {"x"}, {"198.51.100.01"}} {
		if err := m.SetNode(ctx, "a", "", nil, &bad, false, "test"); !errors.Is(err, domain.ErrInvalidData) {
			t.Fatalf("extra IPs %q: got %v", bad, err)
		}
	}
	extra := []string{"198.51.100.1", "2001:db8::1"}
	for _, e := range []*[]string{&extra, nil} { // nil = unchanged
		if err := m.SetNode(ctx, "a", "a.vpn.example.com:51820", nil, e, false, "test"); err != nil {
			t.Fatal(err)
		}
		if n, err := repo.GetHaNode(ctx, "a"); err != nil || !slices.Equal(n.ExtraIps, extra) {
			t.Fatalf("want extra IPs %v, got %+v %v", extra, n, err)
		}
	}
	if ok, err := m.isNodeIp(ctx, "2001:db8::1"); !ok || err != nil {
		t.Fatalf("an extra IP is the node's too: %v %v", ok, err)
	}
	if err := m.SetNode(ctx, "x", "", nil, nil, true, "test"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unknown node: got %v", err)
	}
	if err := m.RemoveNode(ctx, "a"); !errors.Is(err, domain.ErrInvalidData) {
		t.Fatalf("removing a serving node must fail, got %v", err)
	}
	if err := m.SetNode(ctx, "a", "a.vpn.example.com:51820", nil, nil, true, "test"); err != nil {
		t.Fatal(err)
	}
	if err := repo.TouchHaNodeHeartbeat(ctx, "a", time.Now(), "v", "key", nil); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpdateHaNodeProbe(ctx, "a", true, "203.0.113.1", time.Now()); err != nil {
		t.Fatal(err)
	}
	s, err := m.GetStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n := s.Nodes[0]; !n.Draining || n.Endpoint != "a.vpn.example.com:51820" || !n.LastProbeOk ||
		n.EffectiveEndpoint != n.Endpoint {
		t.Fatalf("heartbeat or probe overwrote the settings: %+v", n)
	}
	// an unset endpoint stays unset in the status, so a UI round trip (drain) does not pin the effective one
	if err := repo.SaveInterface(ctx, "wg0", func(*domain.Interface) (*domain.Interface, error) {
		return &domain.Interface{Identifier: "wg0", Type: domain.InterfaceTypeServer, ListenPort: 51820}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.SetNode(ctx, "a", "", nil, nil, true, "test"); err != nil {
		t.Fatal(err)
	}
	if s, err = m.GetStatus(ctx); err != nil {
		t.Fatal(err)
	}
	if n := s.Nodes[0]; n.Endpoint != "" || n.EffectiveEndpoint != "203.0.113.1:51820" {
		t.Fatalf("want stored \"\" and effective 203.0.113.1:51820, got %q %q", n.Endpoint, n.EffectiveEndpoint)
	}
	if err := m.RemoveNode(ctx, "a"); err != nil {
		t.Fatal(err)
	}
}

type fakePeers struct{ deleted []domain.PeerIdentifier }

func (f *fakePeers) PreparePeer(_ context.Context, id domain.InterfaceIdentifier) (*domain.Peer, error) {
	return &domain.Peer{InterfaceIdentifier: id}, nil
}
func (f *fakePeers) CreatePeer(_ context.Context, p *domain.Peer) (*domain.Peer, error) {
	p.Identifier = "new-probe"
	return p, nil
}
func (f *fakePeers) DeletePeer(_ context.Context, id domain.PeerIdentifier) error {
	f.deleted = append(f.deleted, id)
	return nil
}

// The exit check is gone: its probe peer is deleted, the node probe peer stays.
func TestEnsureProbePeersDeletesExitProbe(t *testing.T) {
	m, repo, _ := newTestManager(t)
	ctx := domain.SetUserInfo(context.Background(), domain.SystemAdminContextUserInfo())
	peers := &fakePeers{}
	m.peers = peers
	if err := repo.SaveInterface(ctx, "wg0", func(*domain.Interface) (*domain.Interface, error) {
		return &domain.Interface{Identifier: "wg0", Type: domain.InterfaceTypeServer}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := repo.SavePeer(ctx, "probe", func(*domain.Peer) (*domain.Peer, error) {
		return &domain.Peer{Identifier: "probe", InterfaceIdentifier: "wg0"}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveHaProbePeer(ctx, &domain.HaProbePeer{InterfaceIdentifier: "wg0", PeerIdentifier: "probe",
		ExitPeerIdentifier: "exit-probe"}); err != nil {
		t.Fatal(err)
	}
	if err := m.ensureProbePeers(ctx); err != nil {
		t.Fatal(err)
	}
	probes, _ := repo.GetHaProbePeers(ctx)
	if len(peers.deleted) != 1 || peers.deleted[0] != "exit-probe" || len(probes) != 1 ||
		probes[0].PeerIdentifier != "probe" || probes[0].ExitPeerIdentifier != "" {
		t.Fatalf("deleted %v, probes %+v", peers.deleted, probes)
	}
}

func TestProbeTarget(t *testing.T) {
	m, repo, _ := newTestManager(t)
	ctx := domain.SetUserInfo(context.Background(), domain.SystemAdminContextUserInfo())
	save := func(transports ...clientapi.Transport) {
		if err := repo.SaveInterface(ctx, "wg0", func(*domain.Interface) (*domain.Interface, error) {
			return &domain.Interface{Identifier: "wg0", Type: domain.InterfaceTypeServer, ListenPort: 51820,
				Transports: transports}, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	save()
	if err := repo.SavePeer(ctx, "probe", func(*domain.Peer) (*domain.Peer, error) {
		addr, err := domain.CidrFromString("10.0.0.9/32")
		return &domain.Peer{Identifier: "probe", InterfaceIdentifier: "wg0",
			Interface: domain.PeerInterfaceConfig{Addresses: []domain.Cidr{addr}}}, err
	}); err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveHaProbePeer(ctx, &domain.HaProbePeer{InterfaceIdentifier: "wg0", PeerIdentifier: "probe"}); err != nil {
		t.Fatal(err)
	}
	if got, err := m.probeTarget(ctx); err != nil || got.Endpoint != "51820" || got.Awg != nil {
		t.Fatalf("plain: %+v, %v", got, err)
	}
	save(clientapi.Transport{Kind: clientapi.TransportTls, Port: 443, Path: "/x"},
		clientapi.Transport{Kind: clientapi.TransportAwg, Port: 51801, Awg: map[string]string{"S4": "20"}})
	if got, err := m.probeTarget(ctx); err != nil || got.Endpoint != "51801" || got.Awg["S4"] != "20" {
		t.Fatalf("awg: %+v, %v", got, err)
	}
}
