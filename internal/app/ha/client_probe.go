package ha

import (
	"context"
	"errors"
	"log/slog"

	"github.com/h44z/wg-portal/internal/domain"
	"github.com/h44z/wg-portal/pkg/clientapi"
)

const clientProbePeerName = "telemetry-probe (test sessions of an own host, do not delete)"

// clientProbe returns the probe peer of one of our own hosts, created at its first report: the host's own peer cannot run
// test sessions, as all jumpers share one key and a second session would take over the live one.
func (m *Manager) clientProbe(ctx context.Context, host *domain.Peer) (*clientapi.Probe, error) {
	m.probePeerMu.Lock()
	defer m.probePeerMu.Unlock()
	state, err := m.repo.GetClientState(ctx, host.Identifier)
	if err != nil {
		return nil, err
	}
	missing, err := m.peerMissing(ctx, state.ProbePeer)
	if err != nil {
		return nil, err
	}
	if missing {
		id, err := m.createProbePeer(ctx, host.InterfaceIdentifier, clientProbePeerName)
		if err != nil {
			return nil, err
		}
		state = &domain.ClientState{PeerIdentifier: host.Identifier, ProbePeer: id}
		if err := m.repo.UpsertClientState(ctx, state, "probe_peer"); err != nil {
			return nil, errors.Join(err, m.peers.DeletePeer(ctx, id)) // nobody would ever find it again
		}
	}
	peer, err := m.repo.GetPeer(ctx, state.ProbePeer)
	if err != nil {
		return nil, err
	}
	if len(peer.Interface.Addresses) == 0 {
		return nil, errors.New("the probe peer has no address")
	}
	return &clientapi.Probe{PrivateKey: peer.Interface.KeyPair.PrivateKey, PresharedKey: string(peer.PresharedKey),
		Address: peer.Interface.Addresses[0].Addr}, nil
}

// removeStaleClientProbes deletes the probe peers of hosts that are gone or no longer in statistics.own_hosts.
func (m *Manager) removeStaleClientProbes(ctx context.Context) {
	m.probePeerMu.Lock()
	defer m.probePeerMu.Unlock()
	states, err := m.repo.GetClientStates(ctx)
	if err != nil {
		slog.Warn("client stats: cannot load the client states", "error", err)
		return
	}
	for _, s := range states {
		if s.ProbePeer == "" {
			continue
		}
		gone, err := m.peerMissing(ctx, s.PeerIdentifier)
		if err != nil || (!gone && m.isOwnHost(s.PeerIdentifier)) {
			continue
		}
		if err := m.peers.DeletePeer(ctx, s.ProbePeer); err != nil && !errors.Is(err, domain.ErrNotFound) {
			slog.Warn("client stats: cannot delete a probe peer", "peer", s.ProbePeer, "error", err)
			continue
		}
		s.ProbePeer = ""
		if err := m.repo.UpsertClientState(ctx, &s, "probe_peer"); err != nil {
			slog.Warn("client stats: cannot save the client state", "error", err)
		}
	}
}
