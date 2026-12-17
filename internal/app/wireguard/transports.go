package wireguard

import (
	"cmp"
	"context"
	"crypto/rand"
	"fmt"
	"regexp"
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

// tlsPath is a path nobody guesses: it decides who gets to WireGuard and who sees the web site.
var tlsPath = regexp.MustCompile(`^/[A-Za-z0-9_-]{22,64}$`)

// validateTransports checks the transports of an interface that is about to be saved, see "Coordinator and poll" in
// docs/design/transports.md. AmneziaWG without a port gets the lowest free one, tls without a path a new one.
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
	all, err := m.db.GetAllInterfaces(ctx)
	if err != nil {
		return err
	}
	used, paths := map[int]bool{iface.ListenPort: true}, map[string]bool{}
	for _, other := range all {
		if other.Identifier != iface.Identifier {
			used[other.ListenPort] = true
			for _, t := range other.Transports {
				used[t.Port], paths[t.Path] = true, true
			}
		}
	}
	transports, kinds := slices.Clone(iface.Transports), map[string]bool{}
	for i := range transports {
		t := &transports[i]
		if kinds[t.Kind] {
			return fmt.Errorf("%w: two %q transports", domain.ErrInvalidData, t.Kind)
		}
		kinds[t.Kind] = true
		switch t.Kind {
		case clientapi.TransportAwg:
			err = validateAwg(t, iface, peers, used)
		case clientapi.TransportTls:
			err = validateTls(t, paths)
		default:
			err = fmt.Errorf("%w: unknown transport %q", domain.ErrInvalidData, t.Kind)
		}
		if err != nil {
			return err
		}
	}
	iface.Transports = transports
	return nil
}

func validateTls(t *clientapi.Transport, usedPaths map[string]bool) error {
	t.Port = cmp.Or(t.Port, clientapi.TlsPort)
	t.Path = cmp.Or(t.Path, "/"+rand.Text())
	if t.Port != clientapi.TlsPort || len(t.Awg) > 0 || !tlsPath.MatchString(t.Path) || usedPaths[t.Path] {
		return fmt.Errorf("%w: WebSocket over TLS needs port %d and a random path of its own: / and 22 to 64 letters, "+
			"digits, _ or -", domain.ErrInvalidData, clientapi.TlsPort)
	}
	return nil
}

func validateAwg(t *clientapi.Transport, iface *domain.Interface, peers []domain.Peer, used map[int]bool) error {
	if t.Path != "" {
		return fmt.Errorf("%w: AmneziaWG has no path", domain.ErrInvalidData)
	}
	profile, err := awg.Parse(t.Awg)
	if err != nil {
		return fmt.Errorf("%w: AmneziaWG profile: %w", domain.ErrInvalidData, err)
	}
	if err := checkMtus(profile, iface, peers); err != nil {
		return err
	}
	for port := transportPortFirst; t.Port == 0 && port <= transportPortLast; port++ {
		if !used[port] {
			t.Port = port
		}
	}
	if t.Port < transportPortFirst || t.Port > transportPortLast || used[t.Port] {
		return fmt.Errorf("%w: AmneziaWG needs a free port of its own in %d-%d", domain.ErrInvalidData,
			transportPortFirst, transportPortLast)
	}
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
