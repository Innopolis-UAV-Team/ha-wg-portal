package wireguard

import (
	"context"
	"fmt"
	"slices"

	"github.com/h44z/wg-portal/internal/awg"
	"github.com/h44z/wg-portal/internal/domain"
	"github.com/h44z/wg-portal/pkg/clientapi"
)

// The UDP ports the node compose file publishes for transports. Changing it recreates the nodes' network namespace.
const (
	transportPortFirst = 51801
	transportPortLast  = 51809
)

// validateTransports checks the transports of an interface that is about to be saved, see "Coordinator and poll" in
// docs/design/transports.md. A transport without a port gets the lowest free one.
func (m Manager) validateTransports(ctx context.Context, iface *domain.Interface, peers []domain.Peer) error {
	if !m.cfg.Ha.Enabled() { // HA was turned off: a setting without effect must not block saving
		iface.Transports = nil
	}
	if len(iface.Transports) == 0 {
		return nil
	}
	if !m.cfg.Ha.IsOrchestrator() || iface.Type != domain.InterfaceTypeServer {
		return fmt.Errorf("%w: only server interfaces of an HA cluster have transports", domain.ErrInvalidData)
	}
	if len(iface.Transports) > 1 || iface.Transports[0].Kind != clientapi.TransportAwg || iface.Transports[0].Path != "" {
		return fmt.Errorf("%w: the only transport is one %q, without a path", domain.ErrInvalidData, clientapi.TransportAwg)
	}
	profile, err := awg.Parse(iface.Transports[0].Awg)
	if err != nil {
		return fmt.Errorf("%w: AmneziaWG profile: %w", domain.ErrInvalidData, err)
	}
	if err := checkMtus(profile, iface, peers); err != nil {
		return err
	}

	all, err := m.db.GetAllInterfaces(ctx)
	if err != nil {
		return err
	}
	used := map[int]bool{}
	for _, other := range all {
		if other.Identifier != iface.Identifier {
			used[other.ListenPort] = true
			for _, t := range other.Transports {
				used[t.Port] = true
			}
		}
	}
	used[iface.ListenPort] = true
	transports := slices.Clone(iface.Transports)
	t := &transports[0]
	for port := transportPortFirst; t.Port == 0 && port <= transportPortLast; port++ {
		if !used[port] {
			t.Port = port
		}
	}
	if t.Port < transportPortFirst || t.Port > transportPortLast || used[t.Port] {
		return fmt.Errorf("%w: AmneziaWG needs a free port of its own in %d-%d", domain.ErrInvalidData,
			transportPortFirst, transportPortLast)
	}
	iface.Transports = transports
	return nil
}

// validatePeerTransports checks that the peer's MTU fits the transports of its interface.
func (m Manager) validatePeerTransports(ctx context.Context, peer *domain.Peer) error {
	iface, err := m.db.GetInterface(ctx, peer.InterfaceIdentifier)
	if err != nil {
		return err
	}
	for _, t := range iface.Transports {
		if t.Kind != clientapi.TransportAwg {
			continue
		}
		profile, err := awg.Parse(t.Awg)
		if err != nil {
			return err
		}
		return checkMtus(profile, iface, []domain.Peer{*peer})
	}
	return nil
}

// checkMtus checks the interface's MTU, the default for new peers and every peer's own MTU. An unset MTU counts as the
// one WireGuard would choose.
func checkMtus(profile *awg.Profile, iface *domain.Interface, peers []domain.Peer) error {
	or := func(mtu, fallback int) int {
		if mtu > 0 {
			return mtu
		}
		return fallback
	}
	peerDefault := or(iface.PeerDefMtu, awg.MaxMtu)
	if err := profile.CheckMtu(or(iface.Mtu, awg.MaxMtu)); err != nil {
		return fmt.Errorf("%w: interface: %w", domain.ErrInvalidData, err)
	}
	if err := profile.CheckMtu(peerDefault); err != nil {
		return fmt.Errorf("%w: peer defaults: %w", domain.ErrInvalidData, err)
	}
	for _, p := range peers {
		if err := profile.CheckMtu(or(p.Interface.Mtu.GetValue(), peerDefault)); err != nil {
			return fmt.Errorf("%w: peer %s: %w", domain.ErrInvalidData, p.DisplayName, err)
		}
	}
	return nil
}
