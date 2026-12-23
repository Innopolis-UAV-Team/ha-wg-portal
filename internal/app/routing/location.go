package routing

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/h44z/wg-portal/internal/domain"
)

// meshSpec returns the mesh part of the spec and the MeshIndex of every node that has one. Only HA nodes have a
// mesh; it is on when more than one node has a MeshIndex.
func (m *Manager) meshSpec(ctx context.Context) (domain.PolicySpec, map[string]int, error) {
	var spec domain.PolicySpec
	indexes := map[string]int{}
	if !m.cfg.Ha.IsNode() {
		return spec, indexes, nil
	}
	nodes, err := m.repo.GetHaNodes(ctx)
	if err != nil {
		return spec, nil, fmt.Errorf("load nodes: %w", err)
	}
	for _, n := range nodes {
		if n.MeshIndex == nil {
			continue
		}
		indexes[n.NodeId] = *n.MeshIndex
		switch {
		case n.NodeId == m.cfg.Ha.NodeId:
			spec.MeshIndex = *n.MeshIndex
		case n.MeshPublicKey != "" && n.PublicIp != "":
			spec.MeshLinks = append(spec.MeshLinks, domain.PolicyMeshLink{Index: *n.MeshIndex,
				PublicKey: n.MeshPublicKey, Ip: n.PublicIp, Awg: n.DisguisesMesh()})
		}
	}
	spec.Mesh = len(indexes) > 1
	spec.MeshKey = m.meshKey
	return spec, indexes, nil
}

// meshRoutes returns the addresses and networks of the peers located on another node, routed over that node's wgm.
func meshRoutes(iface *domain.Interface, peers []domain.Peer, locations map[domain.PeerIdentifier]string,
	indexes map[string]int) []domain.PolicyMeshRoute {
	var routes []domain.PolicyMeshRoute
	for _, p := range peers {
		idx, ok := indexes[locations[p.Identifier]]
		if !ok {
			continue
		}
		for _, c := range domain.StripDefaultRoutes(iface.GetAllowedIPs([]domain.Peer{p})) {
			routes = append(routes, domain.PolicyMeshRoute{Dst: c.Prefix().Masked(), Mesh: idx})
		}
	}
	slices.SortFunc(routes, func(a, b domain.PolicyMeshRoute) int { return comparePrefix(a.Dst, b.Dst) })
	return routes
}

// RunLocation runs the location loop of an HA node every domain.LocationInterval until ctx is done, see "Client
// location" in docs/design/jumpers.md.
func (m *Manager) RunLocation(ctx context.Context) {
	ctx = domain.SetUserInfo(ctx, domain.SystemAdminContextUserInfo())
	ticker := time.NewTicker(domain.LocationInterval)
	defer ticker.Stop()
	for {
		if err := m.locate(ctx); err != nil {
			slog.Warn("routing: location update failed, keeping the current locations", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// locate records this node's sessions, the only HaPeerSession writes, and recomputes where peers are located. A
// change of the locations triggers an apply.
func (m *Manager) locate(ctx context.Context) error {
	self := m.cfg.Ha.NodeId
	interfaces, err := m.repo.GetAllInterfaces(ctx)
	if err != nil {
		return fmt.Errorf("load interfaces: %w", err)
	}
	var names []string
	for _, iface := range interfaces {
		if iface.Type == domain.InterfaceTypeServer {
			names = append(names, string(iface.Identifier))
		}
	}
	kernel, err := m.policy.KernelSessions(ctx, names)
	if err != nil {
		return err
	}
	for i := range kernel {
		kernel[i].Endpoint, kernel[i].Transport = m.resolve(kernel[i].Endpoint)
	}
	now := m.now()
	own := ownSessions(kernel, self, now, m.cfg.Backend.ReKeyTimeoutInterval)
	if err := m.repo.SyncHaPeerSessions(ctx, self, own); err != nil {
		return fmt.Errorf("save sessions: %w", err)
	}
	sessions, err := m.repo.GetHaPeerSessions(ctx, "")
	if err != nil {
		return fmt.Errorf("load sessions: %w", err)
	}
	sessions = m.freshSessions(sessions, now)
	probes, err := m.repo.GetHaProbePeers(ctx)
	if err != nil {
		return fmt.Errorf("load probe peers: %w", err)
	}
	candidates, err := m.repo.GetExitCandidates(ctx, "")
	if err != nil {
		return fmt.Errorf("load exit candidates: %w", err)
	}
	nodes, err := m.repo.GetHaNodes(ctx)
	if err != nil {
		return fmt.Errorf("load nodes: %w", err)
	}
	for i, n := range nodes {
		if n.LastHeartbeat != nil {
			local := m.observe("heartbeat/"+n.NodeId, *n.LastHeartbeat, now)
			nodes[i].LastHeartbeat = &local
		}
	}
	leader := domain.StatsLeader(nodes, now, m.cfg.Ha.HeartbeatTimeout) == self
	probePeers, exitPeers := map[domain.PeerIdentifier]bool{}, map[domain.PeerIdentifier]bool{}
	for _, p := range probes {
		probePeers[p.PeerIdentifier], probePeers[p.ExitPeerIdentifier] = true, true
	}
	for _, c := range candidates {
		exitPeers[c.PeerIdentifier] = true
	}

	remote, here := map[domain.PeerIdentifier]string{}, map[domain.PeerIdentifier]bool{}
	for id, node := range domain.PeerLocations(sessions, own, probePeers, exitPeers) {
		if node != self {
			remote[id] = node
		} else {
			here[id] = true
		}
	}
	key := fmt.Sprint(remote) // fmt sorts map keys
	m.locMu.Lock()
	changed := key != m.locationsKey
	if changed {
		m.locations, m.locationsKey = remote, key
	}
	m.here, m.statsLeader = here, leader
	m.locMu.Unlock()
	if changed {
		slog.Debug("routing: peer locations changed", "remote", len(remote))
		m.Kick()
	}
	return nil
}

// freshSessions returns the sessions of the nodes that refreshed them within 3 location ticks, judged on the local
// clock by when their newest UpdatedAt changed, so a node with a skewed clock is neither dead nor immortal.
func (m *Manager) freshSessions(sessions []domain.HaPeerSession, now time.Time) []domain.HaPeerSession {
	newest := map[string]time.Time{}
	for _, s := range sessions {
		if s.UpdatedAt.After(newest[s.NodeId]) {
			newest[s.NodeId] = s.UpdatedAt
		}
	}
	shift := map[string]time.Duration{} // writer clock -> local clock
	for node, v := range newest {
		shift[node] = m.observe("session/"+node, v, now).Sub(v)
	}
	return slices.DeleteFunc(sessions, func(s domain.HaPeerSession) bool {
		return now.Sub(s.UpdatedAt.Add(shift[s.NodeId])) > 3*domain.LocationInterval
	})
}

// observe moves a timestamp another node wrote to the local clock and warns once about a clock offset.
func (m *Manager) observe(writer string, value, now time.Time) time.Time {
	local, skew := m.writerClock.Observe(writer, value, now)
	if skew.Abs() > domain.MaxClockSkew && !m.skewWarned {
		m.skewWarned = true
		slog.Warn("routing: the clock of another HA node is off, check NTP on all nodes: handshake times of "+
			"different nodes are compared", "writer", writer, "offset", skew.Round(time.Second))
	}
	return local
}

// WritesPeerStats reports whether this node writes the peer's PeerStatus and metrics and runs its ping checks: the
// peer is located here, or nowhere and this node is the stats leader. See "Statistics" in docs/design/jumpers.md.
func (m *Manager) WritesPeerStats(id domain.PeerIdentifier) bool {
	m.locMu.Lock()
	defer m.locMu.Unlock()
	if _, remote := m.locations[id]; remote {
		return false
	}
	return m.here[id] || m.statsLeader
}

// WritesInterfaceStats reports whether this node writes the interface statuses: it is the stats leader, the node
// with the lowest id among those with a fresh heartbeat.
func (m *Manager) WritesInterfaceStats() bool {
	m.locMu.Lock()
	defer m.locMu.Unlock()
	return m.statsLeader
}

// ownSessions turns the kernel sessions with a handshake younger than the rekey timeout into rows of this node,
// the freshest per peer (an exit peer is in wg0 and in its wgx).
func ownSessions(kernel []domain.HaPeerSession, nodeId string, now time.Time,
	rekeyTimeout time.Duration) []domain.HaPeerSession {
	byPeer := map[domain.PeerIdentifier]int{}
	var own []domain.HaPeerSession
	for _, s := range kernel {
		if s.LastHandshake == nil || now.Sub(*s.LastHandshake) > rekeyTimeout {
			continue
		}
		s.NodeId, s.UpdatedAt = nodeId, now
		if i, ok := byPeer[s.PeerIdentifier]; ok {
			if s.LastHandshake.After(*own[i].LastHandshake) {
				own[i] = s
			}
			continue
		}
		byPeer[s.PeerIdentifier] = len(own)
		own = append(own, s)
	}
	return own
}
