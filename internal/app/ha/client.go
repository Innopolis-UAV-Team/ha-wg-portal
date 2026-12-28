package ha

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/h44z/wg-portal/internal/app/routing"
	"github.com/h44z/wg-portal/internal/domain"
	"github.com/h44z/wg-portal/pkg/clientapi"
	"github.com/h44z/wg-portal/pkg/routelist"
)

// Coordinator client API, see docs/design/jumpers.md. A standalone server serves it as a cluster of one jumper.

// ensureCoordinatorKey creates the coordinator's X25519 keypair on first start.
func (m *Manager) ensureCoordinatorKey(ctx context.Context) error {
	return m.repo.SaveHaState(ctx, func(s *domain.HaState) error {
		if s.CoordinatorPrivateKey != "" {
			return nil
		}
		kp, err := domain.NewFreshKeypair()
		if err != nil {
			return err
		}
		s.CoordinatorPrivateKey, s.CoordinatorPublicKey = kp.PrivateKey, kp.PublicKey
		slog.Info("ha: created coordinator client API key", "publicKey", kp.PublicKey)
		return nil
	})
}

// CoordinatorPublicKey is the coordinator's client API public key; "" before the first start created it.
func (m *Manager) CoordinatorPublicKey(ctx context.Context) (string, error) {
	state, err := m.repo.GetHaState(ctx)
	if err != nil {
		return "", err
	}
	return state.CoordinatorPublicKey, nil
}

// ClientKey returns the key K shared with the peer. Unknown peers fail with domain.ErrNotFound, disabled and
// expired ones with domain.ErrNoPermission.
func (m *Manager) ClientKey(ctx context.Context, id domain.PeerIdentifier) ([]byte, error) {
	peer, err := m.repo.GetPeer(ctx, id)
	if err != nil {
		return nil, err
	}
	if peer.IsDisabled() || peer.IsExpired() {
		return nil, fmt.Errorf("%w: peer %s is disabled or expired", domain.ErrNoPermission, id)
	}
	state, err := m.repo.GetHaState(ctx)
	if err != nil {
		return nil, err
	}
	if state.CoordinatorPrivateKey == "" {
		return nil, errors.New("no coordinator key yet")
	}
	return clientapi.DeriveKey(state.CoordinatorPrivateKey, peer.Interface.KeyPair.PublicKey)
}

// ClientPoll marks the peer managed, records the poll and returns the client configuration. The poll of an exit
// also records its source IP as the exit's egress IP and the time as its liveness.
func (m *Manager) ClientPoll(ctx context.Context, id domain.PeerIdentifier, version, clientIp string) (
	*clientapi.PollResponse,
	error,
) {
	peer, err := m.repo.GetPeer(ctx, id)
	if err != nil {
		return nil, err
	}
	now := m.now()
	err = m.repo.UpsertClientState(ctx,
		&domain.ClientState{PeerIdentifier: id, Managed: true, LastPollAt: &now, Version: version},
		"managed", "last_poll_at", "version")
	if err != nil {
		return nil, err
	}
	if err := m.repo.UpdateExitCandidatePoll(ctx, id, clientIp, now); err != nil { // a no-op for clients
		return nil, err
	}
	return m.clientPollResponse(ctx, peer)
}

// ClientSetExit assigns the exit of the peer: "" (interface default), "none" or an exit candidate of its interface.
func (m *Manager) ClientSetExit(ctx context.Context, id domain.PeerIdentifier, exit string) (
	*clientapi.PollResponse,
	error,
) {
	peer, err := m.repo.GetPeer(ctx, id)
	if err != nil {
		return nil, err
	}
	if exit != "" && exit != domain.ClientExitNone {
		candidates, err := m.repo.GetExitCandidates(ctx, peer.InterfaceIdentifier)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(candidates, func(c domain.ExitCandidate) bool { return string(c.PeerIdentifier) == exit }) {
			return nil, fmt.Errorf("%w: %s is no exit of interface %s", domain.ErrInvalidData, exit,
				peer.InterfaceIdentifier)
		}
	}
	if err := m.repo.UpsertClientState(ctx, &domain.ClientState{PeerIdentifier: id, Exit: exit}, "exit"); err != nil {
		return nil, err
	}
	return m.clientPollResponse(ctx, peer)
}

// ClientSetJumper sets the node the peer prefers: "" (any) or a node id. The client moves there with the answer.
func (m *Manager) ClientSetJumper(ctx context.Context, id domain.PeerIdentifier, jumper string) (
	*clientapi.PollResponse,
	error,
) {
	peer, err := m.repo.GetPeer(ctx, id)
	if err != nil {
		return nil, err
	}
	if jumper != "" {
		if _, err := m.repo.GetHaNode(ctx, jumper); err != nil {
			return nil, fmt.Errorf("%w: %s is no node", domain.ErrInvalidData, jumper)
		}
	}
	err = m.repo.UpsertClientState(ctx, &domain.ClientState{PeerIdentifier: id, PreferredJumper: jumper},
		"preferred_jumper")
	if err != nil {
		return nil, err
	}
	return m.clientPollResponse(ctx, peer)
}

func (m *Manager) clientPollResponse(ctx context.Context, peer *domain.Peer) (*clientapi.PollResponse, error) {
	iface, err := m.repo.GetInterface(ctx, peer.InterfaceIdentifier)
	if err != nil {
		return nil, err
	}
	candidates, err := m.repo.GetExitCandidates(ctx, peer.InterfaceIdentifier)
	if err != nil {
		return nil, err
	}
	state, err := m.repo.GetClientState(ctx, peer.Identifier)
	if err != nil {
		return nil, err
	}
	_, directHash, err := m.directRules(ctx)
	if err != nil {
		return nil, err
	}
	resp := &clientapi.PollResponse{
		Mode:            clientapi.ModeClient,
		Jumpers:         []clientapi.Jumper{},
		Transports:      iface.Transports,
		Exits:           []clientapi.Exit{},
		AssignedExit:    state.Exit,
		PreferredJumper: state.PreferredJumper,
		Mtu:             peer.Interface.Mtu.GetValue(),
		CoordinatorIps:  m.cfg.Ha.CoordinatorIps,
		Subnets:         []string{},
		DirectRules:     directHash,
	}
	if resp.Mtu == 0 {
		resp.Mtu = iface.PeerDefMtu
	}
	for _, a := range iface.Addresses {
		resp.Subnets = append(resp.Subnets, a.NetworkAddr().String())
	}
	if len(iface.Addresses) > 0 {
		resp.JumperIp = iface.Addresses[0].Addr
	}

	port := iface.ClientPort()
	if m.cfg.Ha.IsOrchestrator() {
		nodes, err := m.repo.GetHaNodes(ctx)
		if err != nil {
			return nil, err
		}
		for _, n := range nodes {
			// always the IP, never Endpoint: resolving a name fails while the tunnel is down
			j := clientapi.Jumper{NodeId: n.NodeId, Ip: n.PublicIp, ExtraIps: n.ExtraIps, Port: port,
				Healthy: n.LastProbeOk, Draining: n.Draining, TlsHost: n.EffectiveTlsHost()}
			if n.MeshIndex != nil {
				j.MeshIndex = *n.MeshIndex
			}
			resp.Jumpers = append(resp.Jumpers, j)
		}
	} else {
		resp.Jumpers = append(resp.Jumpers, clientapi.Jumper{NodeId: m.cfg.Ha.NodeId, MeshIndex: 1,
			Ip: m.cfg.Ha.PublicIp, Port: port, Healthy: true})
	}

	now := m.now()
	for _, c := range candidates {
		exitPeer, err := m.repo.GetPeer(ctx, c.PeerIdentifier)
		if err != nil {
			return nil, err
		}
		e := clientapi.Exit{PeerId: string(c.PeerIdentifier), Name: exitPeer.DisplayName, Healthy: c.Healthy(now),
			IsDefault: c.IsDefault, EgressIp: c.EgressIp}
		if len(exitPeer.Interface.Addresses) > 0 {
			e.TunnelIp = exitPeer.Interface.Addresses[0].Addr
		}
		resp.Exits = append(resp.Exits, e)
		if c.PeerIdentifier == peer.Identifier {
			resp.Mode, resp.TunnelIp = clientapi.ModeExit, e.TunnelIp
			if c.Slot > 0 {
				resp.ExitPort = domain.ExitPortBase + c.Slot
			}
		}
	}
	return resp, nil
}

// ClientDirectRules returns what the clients may send beside the tunnel.
func (m *Manager) ClientDirectRules(ctx context.Context) (*clientapi.DirectRules, error) {
	rules, _, err := m.directRules(ctx)
	return rules, err
}

// directRules builds the clients' rules from the enabled lists, and their hash. Every poll asks for it, so the result
// is kept until a list changes.
func (m *Manager) directRules(ctx context.Context) (*clientapi.DirectRules, string, error) {
	lists, err := m.repo.GetRoutingLists(ctx, false)
	if err != nil {
		return nil, "", err
	}
	key := "lists:"
	for _, l := range lists {
		if l.Enabled && l.Kind != domain.RoutingListBypass {
			key += fmt.Sprintf("%s|%s|%d;", l.Id, l.Kind, l.UpdatedAt.UnixNano())
		}
	}
	m.directMu.Lock()
	defer m.directMu.Unlock()
	if key == m.directKey {
		return m.direct, m.directHash, nil
	}

	var domains, prefixes, blackhole []string
	blocked := routelist.Matcher{}
	for _, meta := range lists {
		if !meta.Enabled || meta.Kind == domain.RoutingListBypass {
			continue
		}
		l, err := m.repo.GetRoutingList(ctx, meta.Id)
		if err != nil {
			return nil, "", err
		}
		parsed, err := routing.ParseList(l.Content)
		if err != nil { // only possible for rows written around the API
			slog.Error("ha: skipping invalid list", "list", l.Name, "error", err)
			continue
		}
		to := &blackhole
		if l.Kind == domain.RoutingListDirect {
			to = &prefixes
			domains = append(domains, parsed.Domains...)
		} else {
			for _, d := range parsed.Domains {
				blocked[d] = domain.RoutingListBlackhole
			}
		}
		for _, p := range parsed.Prefixes {
			*to = append(*to, p.String())
		}
	}
	domains = slices.DeleteFunc(domains, func(d string) bool { _, ok := blocked.Match(d); return ok })
	rules := &clientapi.DirectRules{}
	for _, f := range []struct {
		to   *[]string
		from []string
	}{{&rules.Domains, domains}, {&rules.Prefixes, prefixes}, {&rules.Blackhole, blackhole}} {
		slices.Sort(f.from)
		*f.to = slices.Compact(f.from)
	}
	raw, err := json.Marshal(rules)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(raw)
	m.direct, m.directHash, m.directKey = rules, hex.EncodeToString(sum[:8]), key
	return m.direct, m.directHash, nil
}

// ClientDnsQuery relays the DNS query of a registered node, identified by its public IP, to ha.doh_upstream over
// TCP (no truncation). Other callers get ErrNoPermission: the endpoint is no open resolver.
func (m *Manager) ClientDnsQuery(ctx context.Context, clientIp string, query []byte) ([]byte, error) {
	ok, err := m.isNodeIp(ctx, clientIp)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, domain.ErrNoPermission
	}
	return routelist.Exchange(query, "tcp", m.cfg.Ha.DohUpstream)
}

// isNodeIp reports whether ip is a registered node's public IP. Every DNS query of every user asks, so the IPs are
// cached for 30 s; an unknown IP reloads them (at most once a second), so a node that just joined is let in.
func (m *Manager) isNodeIp(ctx context.Context, ip string) (bool, error) {
	m.nodeIpsMu.Lock()
	defer m.nodeIpsMu.Unlock()
	age := m.now().Sub(m.nodeIpsLoaded)
	if age < 30*time.Second && (m.nodeIps[ip] || age < time.Second) {
		return m.nodeIps[ip], nil
	}
	nodes, err := m.repo.GetHaNodes(ctx)
	if err != nil {
		return false, err
	}
	m.nodeIps = make(map[string]bool, len(nodes))
	for _, n := range nodes {
		m.nodeIps[n.PublicIp] = true
		for _, ip := range n.ExtraIps { // its queries may leave by the other interface
			m.nodeIps[ip] = true
		}
	}
	m.nodeIpsLoaded = m.now()
	return m.nodeIps[ip], nil
}
