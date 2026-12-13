package routing

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/h44z/wg-portal/internal/app"
	"github.com/h44z/wg-portal/internal/domain"
)

type ExitCandidateInfo struct {
	PeerIdentifier domain.PeerIdentifier
	DisplayName    string
	Slot           int
	IsDefault      bool
	EgressIp       string // reported by the exit's poll
	LastPollAt     *time.Time
	Healthy        bool   // the exit's poll is fresh
	Problem        string // the admission check fails (a candidate from before the check existed)
}

type ExitInfo struct {
	InterfaceIdentifier  domain.InterfaceIdentifier
	ActivePeerIdentifier domain.PeerIdentifier // the default exit, empty: none
	Candidates           []ExitCandidateInfo
	// Detected are peers that carry 0.0.0.0/0 or ::/0 but are no candidates, e.g. from before exit nodes
	// existed. Without candidates a standalone server installs that default route for ALL server traffic; HA nodes
	// never install it.
	Detected []ExitCandidateInfo
}

// detectedExits returns the peers that carry the default route marker without being exit candidates.
func detectedExits(candidates []domain.ExitCandidate, peers []domain.Peer) []domain.Peer {
	var detected []domain.Peer
	for _, p := range peers {
		if domain.HasDefaultRoute(p.ExtraAllowedIPsStr) &&
			!slices.ContainsFunc(candidates, func(c domain.ExitCandidate) bool { return c.PeerIdentifier == p.Identifier }) {
			detected = append(detected, p)
		}
	}
	return detected
}

// markerExit returns the candidate that carries the legacy default route marker, if any. Routing ignores the
// marker; it only matters for the migration and for jumpers from before IsDefault.
func markerExit(candidates []domain.ExitCandidate, peers []domain.Peer) *domain.ExitCandidate {
	for _, p := range peers {
		if !domain.HasDefaultRoute(p.ExtraAllowedIPsStr) {
			continue
		}
		for i := range candidates {
			if candidates[i].PeerIdentifier == p.Identifier {
				return &candidates[i]
			}
		}
	}
	return nil
}

func defaultExit(candidates []domain.ExitCandidate) *domain.ExitCandidate {
	for i := range candidates {
		if candidates[i].IsDefault {
			return &candidates[i]
		}
	}
	return nil
}

// moveExitMarker removes 0.0.0.0/0 and ::/0 from the extra allowed IPs of the exit candidates and adds them to the
// selected one (::/0 only if the interface has IPv6). Other peers (site gateways, detected exits) are never
// rewritten. It returns the changed peers, losers first, so the default route is never owned twice.
func moveExitMarker(peers []domain.Peer, candidates []domain.ExitCandidate, selected domain.PeerIdentifier, v6 bool,
) []domain.Peer {
	var losers, winners []domain.Peer
	for _, p := range peers {
		if !slices.ContainsFunc(candidates, func(c domain.ExitCandidate) bool { return c.PeerIdentifier == p.Identifier }) {
			continue
		}
		cidrs, err := domain.CidrsFromString(p.ExtraAllowedIPsStr)
		if err != nil && p.ExtraAllowedIPsStr != "" && p.Identifier != selected {
			continue // unparsable, so it carries no marker the kernel would use; never rewrite it
		}
		next := domain.StripDefaultRoutes(cidrs)
		if p.Identifier == selected {
			next = append(next, domain.CidrFromPrefix(netip.MustParsePrefix("0.0.0.0/0")))
			if v6 {
				next = append(next, domain.CidrFromPrefix(netip.MustParsePrefix("::/0")))
			}
		}
		nextStr := domain.CidrsToString(next)
		if nextStr == p.ExtraAllowedIPsStr {
			continue
		}
		p.ExtraAllowedIPsStr = nextStr
		if p.Identifier == selected {
			winners = append(winners, p)
		} else {
			losers = append(losers, p)
		}
	}
	return append(losers, winners...)
}

func interfaceHasV6(iface *domain.Interface) bool {
	return slices.ContainsFunc(iface.Addresses, func(c domain.Cidr) bool { return !c.IsV4() })
}

func (m *Manager) serverInterface(ctx context.Context, id domain.InterfaceIdentifier) (*domain.Interface, error) {
	iface, err := m.repo.GetInterface(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("interface %s: %w", id, err)
	}
	if iface.Type != domain.InterfaceTypeServer {
		return nil, fmt.Errorf("%w: %s is not a server interface", domain.ErrInvalidData, id)
	}
	return iface, nil
}

func (m *Manager) exitInfo(ctx context.Context, id domain.InterfaceIdentifier) (*ExitInfo, error) {
	candidates, err := m.repo.GetExitCandidates(ctx, id)
	if err != nil {
		return nil, err
	}
	peers, err := m.repo.GetInterfacePeers(ctx, id)
	if err != nil {
		return nil, err
	}
	info := &ExitInfo{InterfaceIdentifier: id, Candidates: []ExitCandidateInfo{}, Detected: []ExitCandidateInfo{}}
	for _, p := range detectedExits(candidates, peers) {
		info.Detected = append(info.Detected, ExitCandidateInfo{PeerIdentifier: p.Identifier, DisplayName: p.DisplayName})
	}
	if d := defaultExit(candidates); d != nil {
		info.ActivePeerIdentifier = d.PeerIdentifier
	}
	for _, c := range candidates {
		ci := ExitCandidateInfo{PeerIdentifier: c.PeerIdentifier, Slot: c.Slot, IsDefault: c.IsDefault,
			EgressIp: c.EgressIp, LastPollAt: c.LastPollAt, Healthy: c.Healthy(m.now())}
		for _, p := range peers {
			if p.Identifier == c.PeerIdentifier {
				ci.DisplayName = p.DisplayName
				if err := m.admit(ctx, &p); err != nil {
					ci.Problem = err.Error()
				}
			}
		}
		info.Candidates = append(info.Candidates, ci)
	}
	return info, nil
}

// GetExits returns the exit configuration of all server interfaces.
func (m *Manager) GetExits(ctx context.Context) ([]ExitInfo, error) {
	if err := domain.ValidateAdminAccessRights(ctx); err != nil {
		return nil, err
	}
	interfaces, err := m.repo.GetAllInterfaces(ctx)
	if err != nil {
		return nil, err
	}
	exits := []ExitInfo{}
	for _, iface := range interfaces {
		if iface.Type != domain.InterfaceTypeServer {
			continue
		}
		info, err := m.exitInfo(ctx, iface.Identifier)
		if err != nil {
			return nil, err
		}
		exits = append(exits, *info)
	}
	return exits, nil
}

// ActiveExit returns the default exit of an interface, or nil if it has none.
func (m *Manager) ActiveExit(ctx context.Context, id domain.InterfaceIdentifier) (*domain.ExitCandidate, error) {
	candidates, err := m.repo.GetExitCandidates(ctx, id)
	if err != nil {
		return nil, err
	}
	return defaultExit(candidates), nil
}

// admit rejects exits whose key a non-admin could download: peers owned by a non-admin user, and peers without
// a stored private key (the coordinator did not generate the key).
func (m *Manager) admit(ctx context.Context, peer *domain.Peer) error {
	if peer.Interface.PrivateKey == "" {
		return fmt.Errorf("%w: exit %s has no stored private key, create the peer with keys generated by "+
			"wg-portal", domain.ErrInvalidData, peer.Identifier)
	}
	if peer.UserIdentifier == "" {
		return nil
	}
	user, err := m.repo.GetUser(ctx, peer.UserIdentifier)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	if user == nil || !user.IsAdmin {
		return fmt.Errorf("%w: exit %s belongs to %s, who is no admin and could download its key", domain.ErrInvalidData,
			peer.Identifier, peer.UserIdentifier)
	}
	return nil
}

// reservedSlots returns the slots whose wgx port equals an interface listen port.
func reservedSlots(interfaces []domain.Interface) map[int]bool {
	used := map[int]bool{}
	for _, iface := range interfaces {
		if s := iface.ListenPort - domain.ExitPortBase; s >= 1 && s <= domain.MaxExitSlot {
			used[s] = true
		}
	}
	return used
}

// allocateSlots gives every candidate without a slot the lowest free one. used holds the taken slots (of all
// interfaces, and the reserved ones) and is updated.
func allocateSlots(candidates []domain.ExitCandidate, used map[int]bool) error {
	for _, c := range candidates {
		if c.Slot > 0 {
			used[c.Slot] = true
		}
	}
	for i := range candidates {
		if candidates[i].Slot > 0 {
			continue
		}
		slot := domain.LowestFree(used, domain.MaxExitSlot)
		if slot == 0 {
			return fmt.Errorf("%w: all %d exit slots are in use", domain.ErrInvalidData, domain.MaxExitSlot)
		}
		candidates[i].Slot, used[slot] = slot, true
	}
	return nil
}

// usedSlots returns the slots of the candidates of all interfaces except id, plus the reserved ones.
func (m *Manager) usedSlots(ctx context.Context, id domain.InterfaceIdentifier) (map[int]bool, error) {
	interfaces, err := m.repo.GetAllInterfaces(ctx)
	if err != nil {
		return nil, err
	}
	all, err := m.repo.GetExitCandidates(ctx, "")
	if err != nil {
		return nil, err
	}
	used := reservedSlots(interfaces)
	for _, c := range all {
		if c.InterfaceIdentifier != id && c.Slot > 0 {
			used[c.Slot] = true
		}
	}
	return used, nil
}

// SetExitCandidates replaces the exit candidates of an interface. Kept candidates keep their slot, default flag
// and poll data; new ones must pass the admission check and get the lowest free slot.
func (m *Manager) SetExitCandidates(
	ctx context.Context,
	id domain.InterfaceIdentifier,
	candidates []domain.ExitCandidate,
) (*ExitInfo, error) {
	if err := domain.ValidateAdminAccessRights(ctx); err != nil {
		return nil, err
	}
	if _, err := m.serverInterface(ctx, id); err != nil {
		return nil, err
	}
	existing, err := m.repo.GetExitCandidates(ctx, id)
	if err != nil {
		return nil, err
	}
	seen := map[domain.PeerIdentifier]bool{}
	for i, c := range candidates {
		if seen[c.PeerIdentifier] {
			return nil, fmt.Errorf("%w: duplicate candidate %s", domain.ErrInvalidData, c.PeerIdentifier)
		}
		seen[c.PeerIdentifier] = true
		if j := slices.IndexFunc(existing, func(e domain.ExitCandidate) bool {
			return e.PeerIdentifier == c.PeerIdentifier
		}); j >= 0 {
			candidates[i] = existing[j]
			continue
		}
		peer, err := m.repo.GetPeer(ctx, c.PeerIdentifier)
		if err != nil {
			return nil, fmt.Errorf("peer %s: %w", c.PeerIdentifier, err)
		}
		if peer.InterfaceIdentifier != id {
			return nil, fmt.Errorf("%w: peer %s does not belong to %s", domain.ErrInvalidData, c.PeerIdentifier, id)
		}
		if err := m.admit(ctx, peer); err != nil {
			return nil, err
		}
		candidates[i] = domain.ExitCandidate{InterfaceIdentifier: id, PeerIdentifier: c.PeerIdentifier,
			CreatedAt: m.now()}
	}
	used, err := m.usedSlots(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := allocateSlots(candidates, used); err != nil {
		return nil, err
	}

	peers, err := m.repo.GetInterfacePeers(ctx, id)
	if err != nil {
		return nil, err
	}
	if marked := markerExit(existing, peers); marked != nil && !seen[marked.PeerIdentifier] {
		if err := m.setMarker(ctx, id, ""); err != nil {
			return nil, err
		}
	}
	if err := m.repo.ReplaceExitCandidates(ctx, id, candidates); err != nil {
		return nil, err
	}
	m.audit(ctx, fmt.Sprintf("Routing: set %d exit candidate(s) for %s", len(candidates), id))
	if err := m.publishRoutes(ctx, id); err != nil {
		return nil, err
	}
	m.Kick()
	return m.exitInfo(ctx, id)
}

// publishRoutes re-syncs the interface routes, so entering exit mode drops an already installed default route.
func (m *Manager) publishRoutes(ctx context.Context, id domain.InterfaceIdentifier) error {
	iface, err := m.repo.GetInterface(ctx, id)
	if err != nil {
		return err
	}
	peers, err := m.repo.GetInterfacePeers(ctx, id)
	if err != nil {
		return err
	}
	m.bus.Publish(app.TopicRouteUpdate, domain.RoutingTableInfo{
		Interface:  *iface,
		AllowedIps: iface.GetAllowedIPs(peers),
		FwMark:     iface.FirewallMark,
		Table:      iface.GetRoutingTable(),
		TableStr:   iface.RoutingTable,
	})
	return nil
}

// SetActiveExit makes the given candidate the default exit of the interface; an empty peer means none.
func (m *Manager) SetActiveExit(ctx context.Context, id domain.InterfaceIdentifier, peer domain.PeerIdentifier) (
	*ExitInfo,
	error,
) {
	if err := domain.ValidateAdminAccessRights(ctx); err != nil {
		return nil, err
	}
	candidates, err := m.repo.GetExitCandidates(ctx, id)
	if err != nil {
		return nil, err
	}
	if peer != "" &&
		!slices.ContainsFunc(candidates, func(c domain.ExitCandidate) bool { return c.PeerIdentifier == peer }) {
		return nil, fmt.Errorf("%w: peer %s is not an exit candidate of %s", domain.ErrInvalidData, peer, id)
	}
	for i := range candidates {
		candidates[i].IsDefault = candidates[i].PeerIdentifier == peer
	}
	if err := m.repo.ReplaceExitCandidates(ctx, id, candidates); err != nil {
		return nil, err
	}
	legacy, err := m.legacyMarkersNeeded(ctx)
	if err != nil {
		return nil, err
	}
	if legacy { // jumpers from before IsDefault still route by the marker
		if err := m.setMarker(ctx, id, peer); err != nil {
			return nil, err
		}
	}
	if peer == "" {
		m.audit(ctx, fmt.Sprintf("Routing: no default exit on %s", id))
	} else {
		m.audit(ctx, fmt.Sprintf("Routing: default exit of %s is now %s", id, peer))
	}
	m.Kick()
	return m.exitInfo(ctx, id)
}

// setMarker saves the moved legacy marker through the WireGuard manager, so a standalone instance applies it to
// the kernel at once, the orchestrator only writes the DB and HA nodes pick it up on reconcile.
func (m *Manager) setMarker(ctx context.Context, id domain.InterfaceIdentifier, peer domain.PeerIdentifier) error {
	iface, err := m.serverInterface(ctx, id)
	if err != nil {
		return err
	}
	peers, err := m.repo.GetInterfacePeers(ctx, id)
	if err != nil {
		return err
	}
	candidates, err := m.repo.GetExitCandidates(ctx, id)
	if err != nil {
		return err
	}
	for _, p := range moveExitMarker(peers, candidates, peer, interfaceHasV6(iface)) {
		if _, err := m.peers.UpdatePeer(ctx, &p); err != nil {
			return fmt.Errorf("update peer %s: %w", p.Identifier, err)
		}
	}
	return nil
}

// ValidatePeer is a hook of the WireGuard manager. It rejects edits of an exit candidate that change its keys or
// give it to an owner who fails the admission check, and adding a default route to the extra allowed IPs of a peer
// of an exit-mode interface unless the peer is an exit candidate.
func (m *Manager) ValidatePeer(ctx context.Context, peer *domain.Peer) error {
	candidates, err := m.repo.GetExitCandidates(ctx, peer.InterfaceIdentifier)
	if err != nil {
		return err
	}
	isCandidate := slices.ContainsFunc(candidates,
		func(c domain.ExitCandidate) bool { return c.PeerIdentifier == peer.Identifier })
	existing, err := m.repo.GetPeer(ctx, peer.Identifier)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	if isCandidate && existing != nil {
		if peer.Interface.PublicKey != existing.Interface.PublicKey ||
			peer.Interface.PrivateKey != existing.Interface.PrivateKey {
			return fmt.Errorf("%w: the keys of exit %s cannot change, remove it from the exit candidates first",
				domain.ErrInvalidData, peer.Identifier)
		}
		if peer.UserIdentifier != existing.UserIdentifier {
			if err := m.admit(ctx, peer); err != nil {
				return err
			}
		}
	}

	if !domain.HasDefaultRoute(peer.ExtraAllowedIPsStr) || len(candidates) == 0 || isCandidate {
		return nil
	}
	// a peer that already had it (from before exit mode, listed as detected) must stay editable
	if existing != nil && domain.HasDefaultRoute(existing.ExtraAllowedIPsStr) {
		return nil
	}
	return fmt.Errorf("%w: %s is in exit mode, only exit candidates may have 0.0.0.0/0 or ::/0 in their "+
		"extra allowed IPs, select the exit node on the routing page", domain.ErrInvalidData, peer.InterfaceIdentifier)
}

// peerNetworks returns what the route manager installs for the interface's peers (GetAllowedIPs) without default
// routes, exit peers and prefixes inside the interface subnets: the networks behind peers, which stay in the
// VPN (overlay) instead of going to an exit.
func peerNetworks(iface *domain.Interface, peers []domain.Peer, candidates []domain.ExitCandidate) []netip.Prefix {
	var nonExit []domain.Peer
	for _, p := range peers {
		if !slices.ContainsFunc(candidates, func(c domain.ExitCandidate) bool { return c.PeerIdentifier == p.Identifier }) {
			nonExit = append(nonExit, p)
		}
	}
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for _, c := range domain.StripDefaultRoutes(iface.GetAllowedIPs(nonExit)) {
		p := c.Prefix().Masked()
		covered := slices.ContainsFunc(iface.Addresses, func(a domain.Cidr) bool {
			return a.Prefix().Bits() <= p.Bits() && a.Prefix().Masked().Contains(p.Addr())
		})
		if !covered && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	slices.SortFunc(out, comparePrefix)
	return out
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// region effective exit

type exitState struct {
	Id      string
	Slot    int
	Default bool
	Usable  bool // the wgx handshake on this jumper is fresh
}

// effectiveExit returns where traffic of a client with the given own exit ("" = interface default) leaves this
// jumper: the assigned exit if usable, else the default exit if usable, else the usable exit with the fewest
// assigned clients, else unreachable (fail closed). Own exit "none", and the default while the interface has no
// default exit, is the main table: no exit chosen means the jumper's own uplink, as before exits existed.
func effectiveExit(own string, exits []exitState, load map[string]int) int {
	hasDefault := slices.ContainsFunc(exits, func(e exitState) bool { return e.Default })
	if own == domain.ClientExitNone || (own == "" && !hasDefault) {
		return domain.ExitTargetMain
	}
	for _, pick := range []func(e exitState) bool{
		func(e exitState) bool { return own != "" && e.Id == own },
		func(e exitState) bool { return e.Default },
	} {
		for _, e := range exits {
			if e.Usable && pick(e) {
				return e.Slot
			}
		}
	}
	best, fewest := domain.ExitTargetUnreachable, 0
	for _, e := range exits {
		if e.Usable && (best == domain.ExitTargetUnreachable || load[e.Id] < fewest) {
			best, fewest = e.Slot, load[e.Id]
		}
	}
	return best
}

// addExits adds the exits with a slot to pi, the 5220 target and a 5215 rule for each client whose own exit leads
// elsewhere. states maps peers to their own exit, load exits to their assigned clients.
func addExits(pi *domain.PolicyInterface, candidates []domain.ExitCandidate, peers []domain.Peer,
	states map[domain.PeerIdentifier]string, load map[string]int, usable map[int]bool) {
	var exits []exitState
	for _, c := range candidates {
		i := slices.IndexFunc(peers, func(p domain.Peer) bool { return p.Identifier == c.PeerIdentifier })
		if c.Slot == 0 || i < 0 { // the slot comes with the coordinator's migration
			continue
		}
		e := domain.PolicyExit{Slot: c.Slot, PublicKey: peers[i].Interface.PublicKey,
			PresharedKey: string(peers[i].PresharedKey)}
		for _, a := range peers[i].Interface.Addresses {
			e.TunnelIps = append(e.TunnelIps, a.Prefix().Addr())
		}
		pi.Exits = append(pi.Exits, e)
		exits = append(exits, exitState{Id: string(c.PeerIdentifier), Slot: c.Slot, Default: c.IsDefault,
			Usable: usable[c.Slot]})
	}
	if len(exits) == 0 {
		return
	}
	pi.DefaultExit = effectiveExit("", exits, load)
	for _, p := range peers {
		own := states[p.Identifier]
		if own == "" {
			continue
		}
		if target := effectiveExit(own, exits, load); target != pi.DefaultExit {
			for _, a := range p.Interface.Addresses {
				pi.ClientExits = append(pi.ClientExits, domain.PolicyClientExit{Source: a.Prefix().Addr(), Exit: target})
			}
		}
	}
	slices.SortFunc(pi.ClientExits, func(a, b domain.PolicyClientExit) int { return a.Source.Compare(b.Source) })
}

// endregion effective exit

// region migration

// legacyMarkersNeeded reports whether a jumper may still route by the 0.0.0.0/0 marker: an HA node that reports
// no version runs code from before IsDefault. A standalone server has no other jumper.
func (m *Manager) legacyMarkersNeeded(ctx context.Context) (bool, error) {
	if !m.cfg.Ha.IsOrchestrator() {
		return false, nil
	}
	nodes, err := m.repo.GetHaNodes(ctx)
	if err != nil {
		return true, err
	}
	return slices.ContainsFunc(nodes, func(n domain.HaNode) bool { return n.Version == "" }), nil
}

// MigrateExits gives candidates from before slots their slot and makes a candidate carrying the legacy marker the
// default exit. Once no jumper routes by the marker any more, it strips the marker from the candidates. It reports
// whether the migration is complete.
func (m *Manager) MigrateExits(ctx context.Context) (bool, error) {
	interfaces, err := m.repo.GetAllInterfaces(ctx)
	if err != nil {
		return false, err
	}
	all, err := m.repo.GetExitCandidates(ctx, "")
	if err != nil {
		return false, err
	}
	legacy, err := m.legacyMarkersNeeded(ctx)
	if err != nil {
		return false, err
	}
	used := reservedSlots(interfaces)
	for _, c := range all {
		if c.Slot > 0 {
			used[c.Slot] = true
		}
	}
	for _, iface := range interfaces {
		var candidates []domain.ExitCandidate
		for _, c := range all {
			if c.InterfaceIdentifier == iface.Identifier {
				candidates = append(candidates, c)
			}
		}
		if len(candidates) == 0 {
			continue
		}
		peers, err := m.repo.GetInterfacePeers(ctx, iface.Identifier)
		if err != nil {
			return false, err
		}
		changed := slices.ContainsFunc(candidates, func(c domain.ExitCandidate) bool { return c.Slot == 0 })
		if err := allocateSlots(candidates, used); err != nil {
			return false, err
		}
		if marked := markerExit(candidates, peers); marked != nil && defaultExit(candidates) == nil {
			marked.IsDefault, changed = true, true
		}
		if changed {
			if err := m.repo.ReplaceExitCandidates(ctx, iface.Identifier, candidates); err != nil {
				return false, err
			}
			slog.Info("routing: migrated exit candidates (slots, default exit)", "interface", iface.Identifier)
		}
		if legacy {
			continue
		}
		for _, p := range peers {
			if !domain.HasDefaultRoute(p.ExtraAllowedIPsStr) || !slices.ContainsFunc(candidates,
				func(c domain.ExitCandidate) bool { return c.PeerIdentifier == p.Identifier }) {
				continue
			}
			cidrs, _ := domain.CidrsFromString(p.ExtraAllowedIPsStr)
			p.ExtraAllowedIPsStr = domain.CidrsToString(domain.StripDefaultRoutes(cidrs))
			if _, err := m.peers.UpdatePeer(ctx, &p); err != nil {
				return false, fmt.Errorf("strip the legacy exit marker of %s: %w", p.Identifier, err)
			}
			slog.Info("routing: removed the legacy exit marker", "interface", iface.Identifier, "peer", p.Identifier)
		}
	}
	return !legacy, nil
}

// RunExitMigration runs MigrateExits until it is complete (coordinator and standalone servers).
func (m *Manager) RunExitMigration(ctx context.Context, interval time.Duration) {
	ctx = domain.SetUserInfo(ctx, domain.SystemAdminContextUserInfo())
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		done, err := m.MigrateExits(ctx)
		if err != nil {
			slog.Warn("routing: exit migration failed, retrying", "error", err)
		}
		if done && err == nil {
			m.Kick()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// endregion migration

// region clients

type ClientInfo struct {
	domain.ClientState
	InterfaceIdentifier domain.InterfaceIdentifier
	DisplayName         string
}

// GetClients returns the peers with a client state (managed clients, or an exit set by the admin).
func (m *Manager) GetClients(ctx context.Context) ([]ClientInfo, error) {
	if err := domain.ValidateAdminAccessRights(ctx); err != nil {
		return nil, err
	}
	states, err := m.repo.GetClientStates(ctx)
	if err != nil {
		return nil, err
	}
	clients := []ClientInfo{}
	for _, s := range states {
		peer, err := m.repo.GetPeer(ctx, s.PeerIdentifier)
		if errors.Is(err, domain.ErrNotFound) {
			continue // a rotated key, re-keyed by the identifier event
		}
		if err != nil {
			return nil, err
		}
		clients = append(clients, ClientInfo{ClientState: s, InterfaceIdentifier: peer.InterfaceIdentifier,
			DisplayName: peer.DisplayName})
	}
	return clients, nil
}

// SetClientExit assigns the exit of a peer: "" (interface default), "none" or an exit candidate of its interface.
func (m *Manager) SetClientExit(ctx context.Context, id domain.PeerIdentifier, exit string) error {
	if err := domain.ValidateAdminAccessRights(ctx); err != nil {
		return err
	}
	peer, err := m.repo.GetPeer(ctx, id)
	if err != nil {
		return err
	}
	if exit != "" && exit != domain.ClientExitNone {
		candidates, err := m.repo.GetExitCandidates(ctx, peer.InterfaceIdentifier)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(candidates, func(c domain.ExitCandidate) bool { return string(c.PeerIdentifier) == exit }) {
			return fmt.Errorf("%w: %s is no exit of interface %s", domain.ErrInvalidData, exit, peer.InterfaceIdentifier)
		}
	}
	if err := m.repo.UpsertClientState(ctx, &domain.ClientState{PeerIdentifier: id, Exit: exit}, "exit"); err != nil {
		return err
	}
	m.audit(ctx, fmt.Sprintf("Routing: exit of %s set to %q", id, exit))
	m.Kick()
	return nil
}

// endregion clients
