package ha

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/h44z/wg-portal/internal"
	"github.com/h44z/wg-portal/internal/config"
	"github.com/h44z/wg-portal/internal/domain"
	"github.com/h44z/wg-portal/pkg/clientapi"
)

// region dependencies

type Repo interface {
	GetHaState(ctx context.Context) (*domain.HaState, error)
	SaveHaState(ctx context.Context, updateFunc func(s *domain.HaState) error) error
	GetHaNodes(ctx context.Context) ([]domain.HaNode, error)
	GetHaNode(ctx context.Context, id string) (*domain.HaNode, error)
	RegisterHaNode(ctx context.Context, node *domain.HaNode) error
	TouchHaNodeHeartbeat(ctx context.Context, id string, at time.Time, version, meshPublicKey string,
		meshHandshakes map[int]time.Time) error
	AllocateHaNodeMeshIndex(ctx context.Context, id string) (int, error)
	UpdateHaNodeProbe(ctx context.Context, id string, ok bool, result string, at time.Time) error
	UpdateHaNodeSettings(ctx context.Context, id, endpoint, tlsHost string, extraIps []string, draining bool) error
	DeleteHaNode(ctx context.Context, id string) error
	GetHaJoinTokens(ctx context.Context) ([]domain.HaJoinToken, error)
	SaveHaJoinToken(ctx context.Context, token *domain.HaJoinToken) error
	DeleteHaJoinToken(ctx context.Context, id string) error
	ConsumeHaJoinToken(ctx context.Context, tokenHash string, now time.Time) error
	GetHaProbePeers(ctx context.Context) ([]domain.HaProbePeer, error)
	SaveHaProbePeer(ctx context.Context, probe *domain.HaProbePeer) error
	GetHaPeerSessions(ctx context.Context, nodeId string) ([]domain.HaPeerSession, error)
	ReplaceHaPeerSessions(ctx context.Context, nodeId string, sessions []domain.HaPeerSession) error

	GetAllInterfaces(ctx context.Context) ([]domain.Interface, error)
	GetInterface(ctx context.Context, id domain.InterfaceIdentifier) (*domain.Interface, error)
	GetPeer(ctx context.Context, id domain.PeerIdentifier) (*domain.Peer, error)
	GetExitCandidates(ctx context.Context, id domain.InterfaceIdentifier) ([]domain.ExitCandidate, error)
	UpdateExitCandidatePoll(ctx context.Context, id domain.PeerIdentifier, egressIp string, at time.Time) error
	GetClientStates(ctx context.Context) ([]domain.ClientState, error)
	GetClientState(ctx context.Context, id domain.PeerIdentifier) (*domain.ClientState, error)
	UpsertClientState(ctx context.Context, s *domain.ClientState, columns ...string) error
	GetRoutingLists(ctx context.Context, withContent bool) ([]domain.RoutingList, error)
	GetRoutingList(ctx context.Context, id string) (*domain.RoutingList, error)
	SaveAuditEntry(ctx context.Context, entry *domain.AuditEntry) error
}

type PeerCreator interface {
	PreparePeer(ctx context.Context, id domain.InterfaceIdentifier) (*domain.Peer, error)
	CreatePeer(ctx context.Context, peer *domain.Peer) (*domain.Peer, error)
	DeletePeer(ctx context.Context, id domain.PeerIdentifier) error
}

// endregion dependencies

const probePeerName = "ha-probe (used by the HA orchestrator, do not delete)"

// StatsSink takes the checked quality figures of the clients. It gets no peer, user or IP.
type StatsSink interface {
	ObserveClientLink(os, asn string, l clientapi.LinkStats)
	ObserveClientSpeedTest(os, asn string, s clientapi.SpeedStats)
	ObserveClientProbe(asn string, p clientapi.ProbeStats)
	ObserveClientAutoMove(os, asn string, move clientapi.AutoMove)
	SetClientReporters(perAsn map[string]int)
}

type Manager struct {
	cfg   *config.Config
	repo  Repo
	peers PeerCreator
	probe Prober
	now   func() time.Time

	meshIndex int    // node role: allocated on the first heartbeat that reaches the DB
	meshKey   string // node role: private key of the wgm links, <ha.data_dir>/mesh.key
	meshPub   string
	// node role: reads the last handshakes of the wgm links from the kernel; nil: not reported
	meshHandshakes func() (map[int]time.Time, error)

	nodeIpsMu     sync.Mutex // coordinator role: public IPs of the nodes, see isNodeIp
	nodeIps       map[string]bool
	nodeIpsLoaded time.Time

	directMu   sync.Mutex // coordinator role: the clients' direct rules, see directRules
	direct     *clientapi.DirectRules
	directHash string
	directKey  string

	stats       StatsSink // nil: the clients' figures are ignored
	statsMu     sync.Mutex
	lastStatsAt map[domain.PeerIdentifier]time.Time
	reporters   map[uint32]map[reporter]time.Time // AS number -> who reported from it, and when last

	probePeerMu sync.Mutex // creating and deleting the probe peers of our own hosts

	asnTable   atomic.Pointer[asnTable]
	asnModTime time.Time // of the loaded statistics.asn_database, refreshAsnTable only
}

func NewManager(cfg *config.Config, repo Repo, peers PeerCreator) *Manager {
	return &Manager{cfg: cfg, repo: repo, peers: peers, probe: WireGuardProbe, now: time.Now}
}

// SetStatsSink makes the manager pass on the quality figures of the clients that share them.
func (m *Manager) SetStatsSink(s StatsSink) { m.stats = s }

// SetMeshReader makes a node report its mesh links with the heartbeat. Call it before StartBackgroundJobs.
func (m *Manager) SetMeshReader(read func() (map[int]time.Time, error)) { m.meshHandshakes = read }

// MeshPrivateKey returns the node's mesh private key, empty before StartBackgroundJobs and on other roles.
func (m *Manager) MeshPrivateKey() string { return m.meshKey }

// StartBackgroundJobs starts the role specific loops. Standalone instances only get the coordinator key.
func (m *Manager) StartBackgroundJobs(ctx context.Context) {
	ctx = domain.SetUserInfo(ctx, domain.SystemAdminContextUserInfo())
	if !m.cfg.Ha.IsNode() { // the coordinator, or a standalone server (a cluster of one jumper)
		if err := m.ensureCoordinatorKey(ctx); err != nil {
			slog.Error("ha: failed to create the coordinator key", "error", err)
		}
		if m.stats != nil && m.cfg.Statistics.AsnDatabase != "" {
			go m.every(ctx, time.Hour, m.refreshAsnTable)
		}
		go m.every(ctx, time.Hour, m.removeStaleClientProbes)
	}
	switch m.cfg.Ha.Role {
	case config.HaRoleNode:
		if key, err := ensureMeshKey(m.cfg.Ha.DataDir); err != nil {
			slog.Error("ha: no mesh key, this node gets no mesh links", "error", err)
		} else {
			m.meshKey, m.meshPub = key.String(), key.PublicKey().String()
		}
		go m.every(ctx, m.cfg.Ha.HeartbeatInterval, m.heartbeat)
	case config.HaRoleOrchestrator:
		if err := m.ensureCaInDb(ctx); err != nil {
			slog.Error("ha: failed to store cluster CA in database", "error", err)
		}
		go m.every(ctx, m.cfg.Ha.ProbeInterval, m.probeNodes)
	}
}

func (m *Manager) every(ctx context.Context, interval time.Duration, fn func(ctx context.Context)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		fn(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// region node

func (m *Manager) heartbeat(ctx context.Context) {
	var handshakes map[int]time.Time
	if m.meshHandshakes != nil {
		var err error
		if handshakes, err = m.meshHandshakes(); err != nil { // the heartbeat must go out anyway
			slog.Warn("ha: failed to read the state of the mesh links", "error", err)
		}
	}
	if err := m.repo.TouchHaNodeHeartbeat(ctx, m.cfg.Ha.NodeId, m.now(), internal.Version, m.meshPub,
		handshakes); err != nil {
		slog.Warn("ha: heartbeat failed", "node", m.cfg.Ha.NodeId, "error", err)
	}
	if m.meshIndex == 0 { // nodes that joined before mesh indexes existed get one here too
		idx, err := m.repo.AllocateHaNodeMeshIndex(ctx, m.cfg.Ha.NodeId)
		if err != nil {
			slog.Warn("ha: mesh index allocation failed", "node", m.cfg.Ha.NodeId, "error", err)
		} else {
			m.meshIndex = idx
			slog.Info("ha: mesh index", "node", m.cfg.Ha.NodeId, "meshIndex", idx)
		}
	}
	m.refreshMembers(ctx)
}

// refreshMembers adds nodes that joined after this one to its members file and galera.cnf. Galera reads
// wsrep_cluster_address only at startup, so a node restarting while the orchestrator is down must know
// the other nodes to rejoin the cluster.
// shortcut: members are only added (the orchestrator's address is not in the database); a removed node
// stays listed, which Galera skips as unreachable. Prune once node addresses change often.
func (m *Manager) refreshMembers(ctx context.Context) {
	nodes, err := m.repo.GetHaNodes(ctx)
	if err != nil {
		return
	}
	members, err := readMembers(m.cfg.Ha.DataDir)
	if err != nil {
		slog.Warn("ha: failed to read members file", "error", err)
		return
	}
	known := len(members)
	for _, n := range nodes {
		if n.PublicIp != "" && !slices.Contains(members, n.PublicIp) {
			members = append(members, n.PublicIp)
		}
	}
	if len(members) == known {
		return
	}
	cfg := *m.cfg // writeGaleraConfig reloads the node fields into the config it gets
	if err := writeMembers(cfg.Ha.DataDir, members); err != nil {
		slog.Warn("ha: failed to update members file", "error", err)
	} else if err := writeGaleraConfig(&cfg, members); err != nil {
		slog.Warn("ha: failed to update galera.cnf", "error", err)
	} else {
		slog.Info("ha: cluster members updated", "members", members)
	}
}

// endregion node

// region orchestrator

func (m *Manager) ensureCaInDb(ctx context.Context) error {
	certPem, err := os.ReadFile(caCertFile(m.cfg.Ha.DataDir))
	if err != nil {
		return fmt.Errorf("run wg-portal -ha-init first: %w", err)
	}
	keyPem, err := os.ReadFile(caKeyFile(m.cfg.Ha.DataDir))
	if err != nil {
		return err
	}
	return m.repo.SaveHaState(ctx, func(s *domain.HaState) error {
		s.CaCertPem, s.CaKeyPem = string(certPem), string(keyPem)
		return nil
	})
}

// probeNodes records which jumpers the coordinator reaches. It is information only (the HA page and the poll's
// Healthy), every jumper serves clients all the time.
func (m *Manager) probeNodes(ctx context.Context) {
	if err := m.ensureProbePeers(ctx); err != nil {
		slog.Warn("ha: failed to create probe peers", "error", err)
	}
	nodes, err := m.repo.GetHaNodes(ctx)
	if err != nil {
		slog.Warn("ha: failed to load nodes", "error", err)
		return
	}
	target, err := m.probeTarget(ctx)
	if err != nil {
		slog.Debug("ha: probing disabled", "reason", err)
		return
	}

	var wg sync.WaitGroup
	for _, node := range nodes {
		wg.Add(1)
		go func(node domain.HaNode) {
			defer wg.Done()
			ok, result := m.probeVia(ctx, target, node.PublicIp)
			if err := m.repo.UpdateHaNodeProbe(ctx, node.NodeId, ok, result, m.now()); err != nil {
				slog.Warn("ha: failed to store probe result", "node", node.NodeId, "error", err)
			}
		}(node)
	}
	wg.Wait()
}

// probeVia requests the probe URL through the node at nodeIp and expects the node's own IP as egress: the probe
// peer never uses an exit (rule 5210).
func (m *Manager) probeVia(ctx context.Context, target ProbeTarget, nodeIp string) (bool, string) {
	target.Endpoint = net.JoinHostPort(nodeIp, target.Endpoint)
	ctx, cancel := context.WithTimeout(ctx, m.cfg.Ha.ProbeTimeout)
	defer cancel()
	got, err := m.probe(ctx, target)
	switch {
	case err != nil:
		return false, err.Error()
	case got != nodeIp:
		return false, fmt.Sprintf("egress %s, expected %s", got, nodeIp)
	default:
		return true, got
	}
}

// probeTarget builds the probe parameters from the first server interface that has the picked probe peer.
// Endpoint only holds the listen port, probeVia prefixes the node IP.
func (m *Manager) probeTarget(ctx context.Context) (ProbeTarget, error) {
	probes, err := m.repo.GetHaProbePeers(ctx)
	if err != nil {
		return ProbeTarget{}, err
	}
	interfaces, err := m.repo.GetAllInterfaces(ctx)
	if err != nil {
		return ProbeTarget{}, err
	}
	for _, probe := range probes {
		for _, iface := range interfaces {
			if iface.Identifier != probe.InterfaceIdentifier || iface.IsDisabled() || probe.PeerIdentifier == "" {
				continue
			}
			peer, err := m.repo.GetPeer(ctx, probe.PeerIdentifier)
			if err != nil || len(peer.Interface.Addresses) == 0 {
				continue
			}
			addr, err := netip.ParseAddr(peer.Interface.Addresses[0].Addr)
			if err != nil {
				continue
			}
			target := ProbeTarget{
				Endpoint:        strconv.Itoa(iface.ClientPort()),
				ServerPublicKey: iface.PublicKey,
				ClientKeys:      peer.Interface.KeyPair,
				PresharedKey:    peer.PresharedKey,
				ClientAddress:   addr,
				ProbeUrl:        m.cfg.Ha.ProbeUrl,
			}
			// a network between here and the node may block plain WireGuard, that says nothing about the node
			if t := iface.Transport(clientapi.TransportAwg); t != nil {
				target.Endpoint, target.Awg = strconv.Itoa(t.Port), t.Awg
			}
			return target, nil
		}
	}
	return ProbeTarget{}, errors.New("no enabled server interface with a probe peer")
}

// ensureProbePeers creates the node probe peer for every server interface that misses one, and deletes the probe
// peer of the removed exit check.
func (m *Manager) ensureProbePeers(ctx context.Context) error {
	probes, err := m.repo.GetHaProbePeers(ctx)
	if err != nil {
		return err
	}
	byIface := map[domain.InterfaceIdentifier]domain.HaProbePeer{}
	for _, p := range probes {
		byIface[p.InterfaceIdentifier] = p
	}
	interfaces, err := m.repo.GetAllInterfaces(ctx)
	if err != nil {
		return err
	}
	for _, iface := range interfaces {
		if iface.Type != domain.InterfaceTypeServer {
			continue
		}
		probe := byIface[iface.Identifier]
		probe.InterfaceIdentifier = iface.Identifier
		changed := false
		if probe.ExitPeerIdentifier != "" {
			err := m.peers.DeletePeer(ctx, probe.ExitPeerIdentifier)
			if err != nil && !errors.Is(err, domain.ErrNotFound) {
				return fmt.Errorf("delete exit probe peer %s: %w", probe.ExitPeerIdentifier, err)
			}
			slog.Info("ha: deleted the exit check probe peer", "interface", iface.Identifier,
				"peer", probe.ExitPeerIdentifier)
			probe.ExitPeerIdentifier, changed = "", true
		}
		missing, err := m.peerMissing(ctx, probe.PeerIdentifier)
		if err != nil {
			return err // a DB error must not create duplicate probe peers
		}
		if missing {
			if probe.PeerIdentifier, err = m.createProbePeer(ctx, iface.Identifier, probePeerName); err != nil {
				return err
			}
			changed = true
		}
		if changed {
			if err := m.repo.SaveHaProbePeer(ctx, &probe); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *Manager) peerMissing(ctx context.Context, id domain.PeerIdentifier) (bool, error) {
	if id == "" {
		return true, nil
	}
	_, err := m.repo.GetPeer(ctx, id)
	if errors.Is(err, domain.ErrNotFound) {
		return true, nil
	}
	return false, err
}

func (m *Manager) createProbePeer(ctx context.Context, id domain.InterfaceIdentifier, name string) (
	domain.PeerIdentifier,
	error,
) {
	peer, err := m.peers.PreparePeer(ctx, id)
	if err != nil {
		return "", fmt.Errorf("prepare probe peer for %s: %w", id, err)
	}
	peer.DisplayName = name
	peer.UserIdentifier = ""
	peer.ExpiresAt = nil
	peer, err = m.peers.CreatePeer(ctx, peer)
	if err != nil {
		return "", fmt.Errorf("create probe peer for %s: %w", id, err)
	}
	slog.Info("ha: created probe peer", "interface", id, "peer", peer.Identifier, "name", name)
	return peer.Identifier, nil
}

// endregion orchestrator

// region admin api

type Status struct {
	State  domain.HaState
	Nodes  []StatusNode
	Mesh   []domain.MeshLink
	Tokens []domain.HaJoinToken
	// ConnectedPeers counts the fresh, connected sessions per node id, HA probe peers excluded.
	ConnectedPeers map[string]int
}

// StatusNode is a node with its stored Endpoint (the admin's, "" = auto) and the endpoint plain clients get.
type StatusNode struct {
	domain.HaNode
	// EffectiveEndpoint is Endpoint, else PublicIp:<port of the first server interface>; read-only.
	EffectiveEndpoint string
	EffectiveTlsHost  string // TlsHost, else the name in Endpoint; "" = no tls transport; read-only
}

// Health returns the state of the nodes and of the links between them. Every party of the cluster knows all of it.
func (m *Manager) Health(ctx context.Context) (domain.ClusterHealth, error) {
	nodes, err := m.repo.GetHaNodes(ctx)
	if err != nil {
		return domain.ClusterHealth{}, err
	}
	connected, err := m.connectedPeers(ctx)
	if err != nil {
		return domain.ClusterHealth{}, err
	}
	now, timeout := m.now(), m.cfg.Ha.HeartbeatTimeout
	health := domain.ClusterHealth{Links: domain.MeshLinks(nodes, now, timeout)}
	for _, n := range nodes {
		health.Nodes = append(health.Nodes, domain.NodeHealth{HaNode: n, ConnectedPeers: connected[n.NodeId],
			Up: n.LastHeartbeat != nil && now.Sub(*n.LastHeartbeat) <= timeout})
	}
	return health, nil
}

func (m *Manager) GetStatus(ctx context.Context) (*Status, error) {
	state, err := m.repo.GetHaState(ctx)
	if err != nil {
		return nil, err
	}
	nodes, err := m.repo.GetHaNodes(ctx)
	if err != nil {
		return nil, err
	}
	tokens, err := m.repo.GetHaJoinTokens(ctx)
	if err != nil {
		return nil, err
	}
	connected, err := m.connectedPeers(ctx)
	if err != nil {
		return nil, err
	}
	interfaces, err := m.repo.GetAllInterfaces(ctx)
	if err != nil {
		return nil, err
	}
	port := 0
	for _, iface := range interfaces {
		if iface.Type == domain.InterfaceTypeServer && !iface.IsDisabled() {
			port = iface.ClientPort()
			break
		}
	}
	statusNodes := make([]StatusNode, len(nodes))
	for i, n := range nodes {
		statusNodes[i] = StatusNode{HaNode: n, EffectiveEndpoint: n.Endpoint, EffectiveTlsHost: n.EffectiveTlsHost()}
		if port != 0 {
			statusNodes[i].EffectiveEndpoint = n.EffectiveEndpoint(port)
		}
	}
	return &Status{State: *state, Nodes: statusNodes, Mesh: domain.MeshLinks(nodes, m.now(), m.cfg.Ha.HeartbeatTimeout),
		Tokens: tokens, ConnectedPeers: connected}, nil
}

// SetNode sets the endpoint ("" = PublicIp:<port>), the TLS host name ("" = the endpoint's, nil = unchanged), the
// extra IPs (nil = unchanged) and the draining flag of a node.
func (m *Manager) SetNode(ctx context.Context, nodeId, endpoint string, tlsHost *string, extraIps *[]string,
	draining bool, actor string,
) error {
	if endpoint != "" {
		host, port, err := net.SplitHostPort(endpoint)
		if p, perr := strconv.Atoi(port); err != nil || host == "" || perr != nil || p < 1 || p > 65535 {
			return fmt.Errorf("%w: endpoint must be host:port, got %q", domain.ErrInvalidData, endpoint)
		}
	}
	if tlsHost != nil && *tlsHost != "" && !domain.IsDnsName(*tlsHost) {
		return fmt.Errorf("%w: the TLS host must be a lower-case DNS name, got %q", domain.ErrInvalidData, *tlsHost)
	}
	node, err := m.repo.GetHaNode(ctx, nodeId)
	if err != nil {
		return fmt.Errorf("node %s: %w", nodeId, err)
	}
	if tlsHost == nil {
		tlsHost = &node.TlsHost
	}
	if extraIps == nil {
		extraIps = &node.ExtraIps
	}
	for i, s := range *extraIps {
		ip, err := netip.ParseAddr(s)
		if err != nil || ip.String() != s || s == node.PublicIp || slices.Contains((*extraIps)[:i], s) {
			return fmt.Errorf("%w: extra IPs must be other IP addresses than the public IP %s, each once, got %q",
				domain.ErrInvalidData, node.PublicIp, s)
		}
	}
	if err := m.repo.UpdateHaNodeSettings(ctx, nodeId, endpoint, *tlsHost, *extraIps, draining); err != nil {
		return err
	}
	_ = m.repo.SaveAuditEntry(ctx, &domain.AuditEntry{
		CreatedAt:   m.now(),
		ContextUser: actor,
		Severity:    domain.AuditSeverityLevelHigh,
		Origin:      "ha",
		Message: fmt.Sprintf("HA: node %s endpoint %q, TLS host %q, extra IPs %v, draining %v", nodeId, endpoint,
			*tlsHost, *extraIps, draining),
	})
	return nil
}

func (m *Manager) connectedPeers(ctx context.Context) (map[string]int, error) {
	probes, err := m.repo.GetHaProbePeers(ctx)
	if err != nil {
		return nil, err
	}
	sessions, err := m.repo.GetHaPeerSessions(ctx, "")
	if err != nil {
		return nil, err
	}
	connected := make(map[string]int)
	for _, s := range sessions {
		isProbe := slices.ContainsFunc(probes, func(p domain.HaProbePeer) bool {
			return p.PeerIdentifier == s.PeerIdentifier || p.ExitPeerIdentifier == s.PeerIdentifier
		})
		if !isProbe && s.Fresh() &&
			s.PeerStatus(m.cfg.Backend.ReKeyTimeoutInterval).IsConnected {
			connected[s.NodeId]++
		}
	}
	return connected, nil
}

// RemoveNode removes a draining node, so a serving jumper is never removed by accident.
func (m *Manager) RemoveNode(ctx context.Context, nodeId string) error {
	node, err := m.repo.GetHaNode(ctx, nodeId)
	if err != nil {
		return err
	}
	if !node.Draining {
		return fmt.Errorf("%w: drain the node before removing it", domain.ErrInvalidData)
	}
	if err := m.repo.DeleteHaNode(ctx, nodeId); err != nil {
		return err
	}
	return m.repo.ReplaceHaPeerSessions(ctx, nodeId, nil)
}

// CreateJoinToken returns the clear text token; only its hash is stored.
func (m *Manager) CreateJoinToken(ctx context.Context, validFor time.Duration, uses int) (string, error) {
	if uses < 1 {
		uses = 1
	}
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	id := hex.EncodeToString(raw[:4])
	token := id + "." + hex.EncodeToString(raw[4:])
	err := m.repo.SaveHaJoinToken(ctx, &domain.HaJoinToken{
		Id:        id,
		TokenHash: hashToken(token),
		CreatedBy: string(domain.GetUserInfo(ctx).Id),
		CreatedAt: m.now(),
		ExpiresAt: m.now().Add(validFor),
		UsesLeft:  uses,
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

func (m *Manager) DeleteJoinToken(ctx context.Context, id string) error {
	return m.repo.DeleteHaJoinToken(ctx, id)
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// endregion admin api

// region registration

type RegisterRequest struct {
	NodeId   string `json:"NodeId"`
	PublicIp string `json:"PublicIp"`
}

type RegisterResponse struct {
	NodeId               string   `json:"NodeId"`
	ClusterName          string   `json:"ClusterName"`
	ClusterAddresses     []string `json:"ClusterAddresses"`
	CaCert               string   `json:"CaCert"`
	Cert                 string   `json:"Cert"`
	Key                  string   `json:"Key"`
	DatabaseDsn          string   `json:"DatabaseDsn"`
	EncryptionPassphrase string   `json:"EncryptionPassphrase"`
	SstUser              string   `json:"SstUser"`
	SstPassword          string   `json:"SstPassword"`
	ListenPorts          []int    `json:"ListenPorts"`
}

var ErrInvalidJoinToken = errors.New("invalid, expired or used up join token")

// Register adds a node to the cluster and returns everything it needs to join Galera.
func (m *Manager) Register(ctx context.Context, token string, req RegisterRequest) (*RegisterResponse, error) {
	if !m.cfg.Ha.IsOrchestrator() {
		return nil, fmt.Errorf("%w: not an orchestrator", domain.ErrInvalidData)
	}
	if req.NodeId == "" || net.ParseIP(req.PublicIp) == nil {
		return nil, fmt.Errorf("%w: NodeId and a valid PublicIp are required", domain.ErrInvalidData)
	}
	// orchestrator side checks first, so a misconfiguration does not use up the token
	state, err := m.repo.GetHaState(ctx)
	if err != nil {
		return nil, err
	}
	if state.CaKeyPem == "" {
		return nil, errors.New("cluster CA missing, run wg-portal -ha-init on the orchestrator")
	}
	dsn, err := localDsn(m.cfg.Database.DSN)
	if err != nil {
		return nil, err
	}

	if err := m.repo.ConsumeHaJoinToken(ctx, hashToken(token), m.now()); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, ErrInvalidJoinToken
		}
		return nil, err
	}
	cert, key, err := SignMemberCert(state.CaCertPem, state.CaKeyPem, req.NodeId, req.PublicIp)
	if err != nil {
		return nil, fmt.Errorf("sign node certificate: %w", err)
	}

	err = m.repo.RegisterHaNode(ctx, &domain.HaNode{
		NodeId:       req.NodeId,
		PublicIp:     req.PublicIp,
		RegisteredAt: m.now(),
	})
	if err != nil {
		return nil, err
	}
	nodes, err := m.repo.GetHaNodes(ctx)
	if err != nil {
		return nil, err
	}
	members := []string{m.cfg.Ha.PublicIp} // every Galera member: orchestrator + all nodes
	for _, n := range nodes {
		members = append(members, n.PublicIp)
	}
	// galera.cnf too: a plain container restart or host reboot does not re-run ha-init, and the bootstrap
	// config (no members) would then refuse to start
	if err := writeMembers(m.cfg.Ha.DataDir, members); err != nil {
		slog.Warn("ha: failed to update members file", "error", err)
	} else if err := writeGaleraConfig(m.cfg, members); err != nil {
		slog.Warn("ha: failed to update galera.cnf", "error", err)
	}

	var ports []int
	if interfaces, err := m.repo.GetAllInterfaces(ctx); err == nil {
		for _, iface := range interfaces {
			if iface.ListenPort != 0 {
				ports = append(ports, iface.ListenPort)
			}
		}
	}

	_ = m.repo.SaveAuditEntry(ctx, &domain.AuditEntry{
		CreatedAt: m.now(),
		Severity:  domain.AuditSeverityLevelHigh,
		Origin:    "ha",
		Message:   fmt.Sprintf("HA: node %s (%s) registered", req.NodeId, req.PublicIp),
	})

	return &RegisterResponse{
		NodeId:               req.NodeId,
		ClusterName:          m.cfg.Ha.Galera.ClusterName,
		ClusterAddresses:     members,
		CaCert:               state.CaCertPem,
		Cert:                 cert,
		Key:                  key,
		DatabaseDsn:          dsn,
		EncryptionPassphrase: m.cfg.Database.EncryptionPassphrase,
		SstUser:              m.cfg.Ha.Galera.SstUser,
		SstPassword:          m.cfg.Ha.Galera.SstPassword,
		ListenPorts:          ports,
	}, nil
}

// localDsn rewrites the orchestrator's MySQL DSN to point at the node's local Galera member.
func localDsn(dsn string) (string, error) {
	parsed, err := mysql.ParseDSN(dsn)
	if err != nil {
		return "", fmt.Errorf("orchestrator database.dsn must be a MySQL/MariaDB DSN: %w", err)
	}
	parsed.Net = "tcp"
	parsed.Addr = "127.0.0.1:3306"
	return parsed.FormatDSN(), nil
}

// endregion registration
