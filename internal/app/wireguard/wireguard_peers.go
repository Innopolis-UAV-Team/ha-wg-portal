package wireguard

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/h44z/wg-portal/internal/app"
	"github.com/h44z/wg-portal/internal/app/audit"
	"github.com/h44z/wg-portal/internal/domain"
)

// CreateDefaultPeer creates a default peer for the given user on all server interfaces.
func (m Manager) CreateDefaultPeer(ctx context.Context, userId domain.UserIdentifier) error {
	if !m.cfg.DefaultPeerCreationEnabled() {
		return nil
	}

	if err := domain.ValidateAdminAccessRights(ctx); err != nil {
		return err
	}

	existingInterfaces, err := m.db.GetAllInterfaces(ctx)
	if err != nil {
		return fmt.Errorf("failed to fetch all interfaces: %w", err)
	}

	user, err := m.db.GetUser(ctx, userId)
	if err != nil {
		return fmt.Errorf("failed to fetch user: %w", err)
	}

	var newPeers []domain.Peer
	for _, iface := range existingInterfaces {
		peer, err := m.prepareDefaultPeer(ctx, &iface, user)
		if err != nil {
			return fmt.Errorf("failed to prepare default peer: %w", err)
		}

		if peer != nil {
			newPeers = append(newPeers, *peer)
		}
	}

	for i, peer := range newPeers {
		_, err := m.CreatePeer(ctx, &newPeers[i])
		if err != nil {
			return fmt.Errorf("failed to create default peer %s on interface %s: %w",
				peer.Identifier, peer.InterfaceIdentifier, err)
		}
	}

	slog.InfoContext(ctx, "created default peers for user", "user", userId, "count", len(newPeers))

	return nil
}

// CreateDefaultPeers creates default peers for all existing users on the given interface.
func (m Manager) CreateDefaultPeers(ctx context.Context, interfaceId domain.InterfaceIdentifier) error {
	if !m.cfg.DefaultPeerCreationEnabled() {
		return nil
	}

	if err := domain.ValidateAdminAccessRights(ctx); err != nil {
		return err
	}

	iface, err := m.db.GetInterface(ctx, interfaceId)
	if err != nil {
		return fmt.Errorf("failed to fetch interface %s: %w", interfaceId, err)
	}

	if !iface.CreateDefaultPeers() {
		return nil
	}

	users, err := m.db.GetAllUsers(ctx)
	if err != nil {
		return fmt.Errorf("failed to fetch all users: %w", err)
	}

	var errs error
	var peerCount int
	for _, user := range users {
		peer, err := m.prepareDefaultPeer(ctx, iface, &user)
		if err != nil {
			errs = errors.Join(errs, fmt.Errorf("failed to prepare default peer for user %s: %w",
				user.Identifier, err))
			continue
		}
		if peer == nil {
			continue
		}
		_, err = m.CreatePeer(ctx, peer)
		if err != nil {
			errs = errors.Join(errs, fmt.Errorf("failed to create default peer for user %s: %w",
				user.Identifier, err))
			continue
		}
		peerCount++
	}

	if errs != nil {
		return fmt.Errorf("failed to create default peers for interface %s: %w", interfaceId, errs)
	}

	slog.InfoContext(ctx, "created default peers for interface", "interface", interfaceId, "count", peerCount)

	return nil
}

// GetUserPeers returns all peers for the given user.
func (m Manager) GetUserPeers(ctx context.Context, id domain.UserIdentifier) ([]domain.Peer, error) {
	if err := domain.ValidateUserAccessRights(ctx, id); err != nil {
		return nil, err
	}

	return m.db.GetUserPeers(ctx, id)
}

// PreparePeer prepares a new peer for the given interface with fresh keys and ip addresses.
// The address is one of the current user's realm.
func (m Manager) PreparePeer(ctx context.Context, id domain.InterfaceIdentifier) (*domain.Peer, error) {
	realm, err := m.userRealm(ctx, id, domain.GetUserInfo(ctx).Id)
	if err != nil {
		return nil, err
	}
	return m.preparePeer(ctx, id, realm)
}

// PrepareRealmPeer prepares a new peer like PreparePeer, with an address of the given realm ("": the main one).
func (m Manager) PrepareRealmPeer(ctx context.Context, id domain.InterfaceIdentifier, realmId string) (
	*domain.Peer, error) {
	if err := domain.ValidateAdminAccessRights(ctx); err != nil {
		return nil, err
	}
	if realmId == "" {
		return m.preparePeer(ctx, id, nil)
	}
	realms, err := m.db.GetRealms(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to load realms: %w", err)
	}
	for _, r := range interfaceRealms(realms, id) {
		if r.Id == realmId {
			return m.preparePeer(ctx, id, &r)
		}
	}
	return nil, fmt.Errorf("unable to find realm %s: %w", realmId, domain.ErrNotFound)
}

func (m Manager) preparePeer(ctx context.Context, id domain.InterfaceIdentifier, realm *domain.Realm) (
	*domain.Peer, error) {
	if !m.cfg.Core.SelfProvisioningAllowed {
		if err := domain.ValidateAdminAccessRights(ctx); err != nil {
			return nil, err
		}
	}

	currentUser := domain.GetUserInfo(ctx)

	if err := m.checkInterfaceAccess(ctx, id); err != nil {
		return nil, err
	}

	iface, err := m.db.GetInterface(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("unable to find interface %s: %w", id, err)
	}

	if m.cfg.Core.SelfProvisioningAllowed && !currentUser.IsAdmin && iface.Type != domain.InterfaceTypeServer {
		return nil, fmt.Errorf("self provisioning is only allowed for server interfaces: %w", domain.ErrNoPermission)
	}

	ips, err := m.freshAddresses(ctx, iface, realm)
	if err != nil {
		return nil, fmt.Errorf("unable to get fresh ip addresses: %w", err)
	}
	allowedIPs := iface.PeerDefAllowedIPsStr
	if realm != nil {
		allowedIPs = withSubnets(allowedIPs, realm.Subnets())
	}

	kp, err := domain.NewFreshKeypair()
	if err != nil {
		return nil, fmt.Errorf("failed to generate keys: %w", err)
	}

	pk, err := domain.NewPreSharedKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate preshared key: %w", err)
	}

	peerMode := domain.InterfaceTypeClient
	if iface.Type == domain.InterfaceTypeClient {
		peerMode = domain.InterfaceTypeServer
	}

	peerId := domain.PeerIdentifier(kp.PublicKey)
	freshPeer := &domain.Peer{
		CreatedBy:           string(currentUser.Id),
		UpdatedBy:           string(currentUser.Id),
		CreatedAt:           time.Now(),
		UpdatedAt:           time.Now(),
		Endpoint:            domain.NewConfigOption(iface.PeerDefEndpoint, true),
		EndpointPublicKey:   domain.NewConfigOption(iface.PublicKey, true),
		AllowedIPsStr:       domain.NewConfigOption(allowedIPs, true),
		ExtraAllowedIPsStr:  "",
		PresharedKey:        pk,
		PersistentKeepalive: domain.NewConfigOption(iface.PeerDefPersistentKeepalive, true),
		Identifier:          peerId,
		UserIdentifier:      currentUser.Id,
		InterfaceIdentifier: iface.Identifier,
		Disabled:            nil,
		DisabledReason:      "",
		ExpiresAt:           nil,
		Notes:               "",
		Interface: domain.PeerInterfaceConfig{
			KeyPair:           kp,
			Type:              peerMode,
			Addresses:         ips,
			CheckAliveAddress: "",
			DnsStr:            domain.NewConfigOption(iface.PeerDefDnsStr, true),
			DnsSearchStr:      domain.NewConfigOption(iface.PeerDefDnsSearchStr, true),
			Mtu:               domain.NewConfigOption(iface.PeerDefMtu, true),
			FirewallMark:      domain.NewConfigOption(iface.PeerDefFirewallMark, true),
			RoutingTable:      domain.NewConfigOption(iface.PeerDefRoutingTable, true),
			PreUp:             domain.NewConfigOption(iface.PeerDefPreUp, true),
			PostUp:            domain.NewConfigOption(iface.PeerDefPostUp, true),
			PreDown:           domain.NewConfigOption(iface.PeerDefPreDown, true),
			PostDown:          domain.NewConfigOption(iface.PeerDefPostDown, true),
		},
	}
	freshPeer.GenerateDisplayName("")

	return freshPeer, nil
}

// GetPeer returns the peer with the given identifier.
func (m Manager) GetPeer(ctx context.Context, id domain.PeerIdentifier) (*domain.Peer, error) {
	peer, err := m.db.GetPeer(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("unable to find peer %s: %w", id, err)
	}

	if err := domain.ValidateUserAccessRights(ctx, peer.UserIdentifier); err != nil {
		return nil, err
	}

	return peer, nil
}

// CreatePeer creates a new peer.
func (m Manager) CreatePeer(ctx context.Context, peer *domain.Peer) (*domain.Peer, error) {
	if !m.cfg.Core.SelfProvisioningAllowed {
		if err := domain.ValidateAdminAccessRights(ctx); err != nil {
			return nil, err
		}
	} else {
		if err := domain.ValidateUserAccessRights(ctx, peer.UserIdentifier); err != nil {
			return nil, err
		}
		if err := m.checkInterfaceAccess(ctx, peer.InterfaceIdentifier); err != nil {
			return nil, err
		}
	}

	sessionUser := domain.GetUserInfo(ctx)

	peer.Identifier = domain.PeerIdentifier(peer.Interface.PublicKey) // ensure that identifier corresponds to the public key

	// Enforce peer limit for non-admin users if LimitAdditionalUserPeers is set
	if m.cfg.Core.SelfProvisioningAllowed && !sessionUser.IsAdmin && m.cfg.Advanced.LimitAdditionalUserPeers > 0 {
		peers, err := m.db.GetUserPeers(ctx, peer.UserIdentifier)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch peers for user %s: %w", peer.UserIdentifier, err)
		}
		// Count enabled peers (disabled IS NULL) that are not in the trash
		peerCount := 0
		for _, p := range peers {
			if !p.IsDisabled() && !p.IsTrashed() {
				peerCount++
			}
		}
		totalAllowedPeers := 1 + m.cfg.Advanced.LimitAdditionalUserPeers // 1 default peer + x additional peers
		if peerCount >= totalAllowedPeers {
			slog.WarnContext(ctx, "peer creation blocked due to limit",
				"user", peer.UserIdentifier,
				"current_count", peerCount,
				"allowed_count", totalAllowedPeers)
			return nil, fmt.Errorf("peer limit reached (%d peers allowed): %w", totalAllowedPeers,
				domain.ErrNoPermission)
		}
	}

	existingPeer, err := m.db.GetPeer(ctx, peer.Identifier)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return nil, fmt.Errorf("unable to load existing peer %s: %w", peer.Identifier, err)
	}
	if existingPeer != nil {
		return nil, fmt.Errorf("peer %s already exists: %w", peer.Identifier, domain.ErrDuplicateEntry)
	}

	// if a peer is self provisioned, ensure that only allowed fields are set from the request
	if !sessionUser.IsAdmin {
		preparedPeer, err := m.PreparePeer(ctx, peer.InterfaceIdentifier)
		if err != nil {
			return nil, fmt.Errorf("failed to prepare peer for interface %s: %w", peer.InterfaceIdentifier, err)
		}

		preparedPeer.OverwriteUserEditableFields(peer, m.cfg)

		peer = preparedPeer
	}

	if err := m.validatePeerCreation(ctx, existingPeer, peer); err != nil {
		return nil, fmt.Errorf("creation not allowed: %w", err)
	}

	err = m.savePeers(ctx, peer)
	if err != nil {
		return nil, fmt.Errorf("creation failure: %w", err)
	}

	m.bus.Publish(app.TopicPeerCreated, *peer)

	return peer, nil
}

// CreateMultiplePeers creates multiple new peers for the given user identifiers.
// It calls PreparePeer for each user identifier in the request.
func (m Manager) CreateMultiplePeers(
	ctx context.Context,
	interfaceId domain.InterfaceIdentifier,
	r *domain.PeerCreationRequest,
) ([]domain.Peer, error) {
	if err := domain.ValidateAdminAccessRights(ctx); err != nil {
		return nil, err
	}

	createdPeers := make([]domain.Peer, 0, len(r.UserIdentifiers))

	for _, id := range r.UserIdentifiers {
		realm, err := m.userRealm(ctx, interfaceId, domain.UserIdentifier(id))
		if err != nil {
			return nil, err
		}
		freshPeer, err := m.preparePeer(ctx, interfaceId, realm)
		if err != nil {
			return nil, fmt.Errorf("failed to prepare peer for interface %s: %w", interfaceId, err)
		}

		freshPeer.UserIdentifier = domain.UserIdentifier(id) // use id as user identifier. peers are allowed to have invalid user identifiers
		if r.Prefix != "" {
			freshPeer.DisplayName = r.Prefix + " " + freshPeer.DisplayName
		}

		if err := m.validatePeerCreation(ctx, nil, freshPeer); err != nil {
			return nil, fmt.Errorf("creation not allowed: %w", err)
		}

		// Save immediately to reserve the assigned IPs so the next prepared peer gets the next free IPs
		if err := m.savePeers(ctx, freshPeer); err != nil {
			return nil, fmt.Errorf("failed to create new peer %s: %w", freshPeer.Identifier, err)
		}

		createdPeers = append(createdPeers, *freshPeer)

		m.bus.Publish(app.TopicPeerCreated, *freshPeer)
	}

	return createdPeers, nil
}

// UpdatePeer updates the given peer.
func (m Manager) UpdatePeer(ctx context.Context, peer *domain.Peer) (*domain.Peer, error) {
	existingPeer, err := m.db.GetPeer(ctx, peer.Identifier)
	if err != nil {
		return nil, fmt.Errorf("unable to load existing peer %s: %w", peer.Identifier, err)
	}

	if err := domain.ValidateUserAccessRights(ctx, existingPeer.UserIdentifier); err != nil {
		return nil, err
	}

	if err := m.checkInterfaceAccess(ctx, existingPeer.InterfaceIdentifier); err != nil {
		return nil, err
	}

	if err := m.validatePeerModifications(ctx, existingPeer, peer); err != nil {
		return nil, fmt.Errorf("update not allowed: %w", err)
	}

	sessionUser := domain.GetUserInfo(ctx)

	// if a peer is self provisioned, ensure that only allowed fields are set from the request
	if !sessionUser.IsAdmin {
		originalPeer, err := m.db.GetPeer(ctx, peer.Identifier)
		if err != nil {
			return nil, fmt.Errorf("unable to load existing peer %s: %w", peer.Identifier, err)
		}
		originalPeer.OverwriteUserEditableFields(peer, m.cfg)

		peer = originalPeer
	}

	peer.TrashedAt = existingPeer.TrashedAt // only changed by TrashPeer and RestorePeer

	if err := peer.ValidateKeys(); err != nil {
		return nil, fmt.Errorf("update not allowed: %w", err)
	}

	// handle peer identifier change (new public key)
	if existingPeer.Identifier != domain.PeerIdentifier(peer.Interface.PublicKey) {
		peer.Identifier = domain.PeerIdentifier(peer.Interface.PublicKey) // set new identifier

		// check for already existing peer with new identifier
		duplicatePeer, err := m.db.GetPeer(ctx, peer.Identifier)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return nil, fmt.Errorf("unable to load existing peer %s: %w", peer.Identifier, err)
		}
		if duplicatePeer != nil {
			return nil, fmt.Errorf("peer %s already exists: %w", peer.Identifier, domain.ErrDuplicateEntry)
		}

		// delete old peer
		err = m.DeletePeer(ctx, existingPeer.Identifier)
		if err != nil {
			return nil, fmt.Errorf("failed to delete old peer %s for %s: %w",
				existingPeer.Identifier, peer.Identifier, err)
		}

		// save new peer
		err = m.savePeers(ctx, peer)
		if err != nil {
			return nil, fmt.Errorf("update failure for re-identified peer %s (was %s): %w",
				peer.Identifier, existingPeer.Identifier, err)
		}

		// publish event
		m.bus.Publish(app.TopicPeerIdentifierUpdated, existingPeer.Identifier, peer.Identifier)
	} else { // normal update
		err = m.savePeers(ctx, peer)
		if err != nil {
			return nil, fmt.Errorf("update failure: %w", err)
		}
	}

	m.bus.Publish(app.TopicPeerUpdated, *peer)
	if existingPeer.UserIdentifier != peer.UserIdentifier {
		m.bus.Publish(app.TopicAuditPeerChanged, domain.AuditEventWrapper[audit.PeerEvent]{
			Ctx: ctx,
			Event: audit.PeerEvent{
				Action:        "transfer",
				Peer:          *peer,
				PreviousOwner: existingPeer.UserIdentifier,
			},
		})
	}

	return peer, nil
}

// TransferPeers makes the given user the owner of the peers. Keys and addresses stay, so the devices keep working
// (and a previous owner who still has the config can keep using it).
func (m Manager) TransferPeers(ctx context.Context, userId domain.UserIdentifier, ids ...domain.PeerIdentifier) error {
	if err := domain.ValidateAdminAccessRights(ctx); err != nil {
		return err
	}

	user, err := m.db.GetUser(ctx, userId)
	if err != nil {
		return fmt.Errorf("unable to find user %s: %w", userId, err)
	}
	if user.IsDisabled() {
		return fmt.Errorf("user %s is disabled: %w", userId, domain.ErrInvalidData)
	}

	for _, id := range ids {
		peer, err := m.db.GetPeer(ctx, id)
		if err != nil {
			return fmt.Errorf("unable to find peer %s: %w", id, err)
		}
		peer.UserIdentifier = user.Identifier
		if _, err := m.UpdatePeer(ctx, peer); err != nil {
			return fmt.Errorf("failed to transfer peer %s: %w", id, err)
		}
	}

	return nil
}

// TrashPeer moves the peer to the trash. It stays on its interface: a device that still uses it restores it, otherwise
// it is deleted after the retention time, see checkTrashedPeers. With a retention time of 0 it is deleted at once.
func (m Manager) TrashPeer(ctx context.Context, id domain.PeerIdentifier) error {
	if m.cfg.Advanced.TrashRetention <= 0 {
		return m.DeletePeer(ctx, id)
	}
	now := time.Now()
	return m.setTrashedAt(ctx, id, &now, "trash")
}

// RestorePeer takes the peer out of the trash.
func (m Manager) RestorePeer(ctx context.Context, id domain.PeerIdentifier) error {
	return m.setTrashedAt(ctx, id, nil, "restore")
}

func (m Manager) setTrashedAt(ctx context.Context, id domain.PeerIdentifier, at *time.Time, action string) error {
	peer, err := m.getDeletablePeer(ctx, id)
	if err != nil {
		return err
	}

	err = m.db.SavePeer(ctx, id, func(p *domain.Peer) (*domain.Peer, error) {
		p.TrashedAt = at
		return p, nil
	})
	if err != nil {
		return fmt.Errorf("failed to %s peer %s: %w", action, id, err)
	}

	m.bus.Publish(app.TopicAuditPeerChanged, domain.AuditEventWrapper[audit.PeerEvent]{
		Ctx:   ctx,
		Event: audit.PeerEvent{Action: action, Peer: *peer},
	})

	return nil
}

// getDeletablePeer returns the peer if the current user is allowed to delete it.
func (m Manager) getDeletablePeer(ctx context.Context, id domain.PeerIdentifier) (*domain.Peer, error) {
	peer, err := m.db.GetPeer(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("unable to find peer %s: %w", id, err)
	}

	if err := domain.ValidateUserAccessRights(ctx, peer.UserIdentifier); err != nil {
		return nil, err
	}

	if err := m.checkInterfaceAccess(ctx, peer.InterfaceIdentifier); err != nil {
		return nil, err
	}

	if err := m.validatePeerDeletion(ctx, peer); err != nil {
		return nil, fmt.Errorf("delete not allowed: %w", err)
	}

	return peer, nil
}

// DeletePeer deletes the peer with the given identifier for good, also if it is not in the trash.
func (m Manager) DeletePeer(ctx context.Context, id domain.PeerIdentifier) error {
	peer, err := m.getDeletablePeer(ctx, id)
	if err != nil {
		return err
	}

	iface, err := m.db.GetInterface(ctx, peer.InterfaceIdentifier)
	if err != nil {
		return fmt.Errorf("unable to find interface %s: %w", peer.InterfaceIdentifier, err)
	}

	err = m.wg.GetController(*iface).DeletePeer(ctx, peer.InterfaceIdentifier, id)
	if err != nil {
		return fmt.Errorf("wireguard failed to delete peer %s: %w", id, err)
	}

	err = m.db.DeletePeer(ctx, id)
	if err != nil {
		return fmt.Errorf("failed to delete peer %s: %w", id, err)
	}

	peers, err := m.db.GetInterfacePeers(ctx, iface.Identifier)
	if err != nil {
		return fmt.Errorf("failed to load peers for interface %s: %w", iface.Identifier, err)
	}

	m.bus.Publish(app.TopicPeerDeleted, *peer)
	// Update routes after peers have changed
	m.bus.Publish(app.TopicRouteUpdate, domain.RoutingTableInfo{
		Interface:  *iface,
		AllowedIps: iface.GetAllowedIPs(peers),
		FwMark:     iface.FirewallMark,
		Table:      iface.GetRoutingTable(),
		TableStr:   iface.RoutingTable,
	})
	// Update interface after peers have changed
	m.bus.Publish(app.TopicPeerInterfaceUpdated, peer.InterfaceIdentifier)

	return nil
}

// GetPeerStats returns the status of the peers of the given interface. With a HA node id, the statuses are
// built from the sessions that node's kernel reported, instead of peer_statuses (written by the node each peer is on).
func (m Manager) GetPeerStats(
	ctx context.Context,
	id domain.InterfaceIdentifier,
	nodeId string,
) ([]domain.PeerStatus, error) {
	_, peers, err := m.db.GetInterfaceAndPeers(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch peers for interface %s: %w", id, err)
	}

	peerIds := make([]domain.PeerIdentifier, len(peers))
	for i, peer := range peers {
		if err := domain.ValidateUserAccessRights(ctx, peer.UserIdentifier); err != nil {
			return nil, err
		}

		peerIds[i] = peer.Identifier
	}

	if nodeId == "" {
		return m.db.GetPeersStats(ctx, peerIds...)
	}

	sessions, err := m.db.GetHaPeerSessions(ctx, nodeId)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch sessions of node %s: %w", nodeId, err)
	}
	stats := make([]domain.PeerStatus, 0, len(sessions))
	// shortcut: linear peer lookup per session, switch to a set if interfaces grow to many thousand peers
	for _, s := range sessions {
		if slices.Contains(peerIds, s.PeerIdentifier) && s.Fresh() {
			stats = append(stats, s.PeerStatus(m.cfg.Backend.ReKeyTimeoutInterval))
		}
	}
	return stats, nil
}

// GetUserPeerStats returns the status of all peers for the given user.
func (m Manager) GetUserPeerStats(ctx context.Context, id domain.UserIdentifier) ([]domain.PeerStatus, error) {
	if err := domain.ValidateUserAccessRights(ctx, id); err != nil {
		return nil, err
	}

	peers, err := m.db.GetUserPeers(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch peers for user %s: %w", id, err)
	}

	peerIds := make([]domain.PeerIdentifier, len(peers))
	for i, peer := range peers {
		peerIds[i] = peer.Identifier
	}

	return m.db.GetPeersStats(ctx, peerIds...)
}

// region helper-functions

func (m Manager) savePeers(ctx context.Context, peers ...*domain.Peer) error {
	interfaces := make(map[domain.InterfaceIdentifier]domain.Interface)

	for _, peer := range peers {
		// get interface from db if it is not yet in the map
		if _, ok := interfaces[peer.InterfaceIdentifier]; !ok {
			iface, err := m.db.GetInterface(ctx, peer.InterfaceIdentifier)
			if err != nil {
				return fmt.Errorf("unable to find interface %s: %w", peer.InterfaceIdentifier, err)
			}
			interfaces[peer.InterfaceIdentifier] = *iface
		}

		iface := interfaces[peer.InterfaceIdentifier]

		// Always save the peer to the backend, regardless of disabled/expired state
		// The backend will handle the disabled state appropriately
		err := m.db.SavePeer(ctx, peer.Identifier, func(p *domain.Peer) (*domain.Peer, error) {
			peer.CopyCalculatedAttributes(p)

			err := m.wg.GetController(iface).SavePeer(ctx, peer.InterfaceIdentifier, peer.Identifier,
				func(pp *domain.PhysicalPeer) (*domain.PhysicalPeer, error) {
					domain.MergeToPhysicalPeer(pp, peer)
					return pp, nil
				})
			if err != nil {
				return nil, fmt.Errorf("failed to save wireguard peer %s: %w", peer.Identifier, err)
			}

			return peer, nil
		})
		if err != nil {
			return fmt.Errorf("save failure for peer %s: %w", peer.Identifier, err)
		}

		// publish event

		m.bus.Publish(app.TopicAuditPeerChanged, domain.AuditEventWrapper[audit.PeerEvent]{
			Ctx: ctx,
			Event: audit.PeerEvent{
				Action: "save",
				Peer:   *peer,
			},
		})
	}

	// Update routes after peers have changed
	for id, iface := range interfaces {
		interfacePeers, err := m.db.GetInterfacePeers(ctx, id)
		if err != nil {
			return fmt.Errorf("failed to re-load peers for interface %s: %w", id, err)
		}

		m.bus.Publish(app.TopicRouteUpdate, domain.RoutingTableInfo{
			Interface:  iface,
			AllowedIps: iface.GetAllowedIPs(interfacePeers),
			FwMark:     iface.FirewallMark,
			Table:      iface.GetRoutingTable(),
			TableStr:   iface.RoutingTable,
		})
	}

	for iface := range interfaces {
		m.bus.Publish(app.TopicPeerInterfaceUpdated, iface)
	}

	return nil
}

// validatePeerAddresses rejects new addresses that the interface or another of its peers already has: WireGuard would
// silently move the address to the peer that is saved last. Addresses the peer already had are not checked, so a
// duplicate from before this check can still be edited, transferred and disabled.
// shortcut: no lock between this check and the save, add one if peers are created by parallel requests
func (m Manager) validatePeerAddresses(ctx context.Context, old, new *domain.Peer) error {
	if new.Interface.Type == domain.InterfaceTypeServer {
		return nil // a remote server, its addresses are not used as allowed IPs
	}

	added := make(map[string]bool, len(new.Interface.Addresses))
	for _, a := range new.Interface.Addresses {
		added[a.Addr] = true
	}
	if old != nil {
		for _, a := range old.Interface.Addresses {
			delete(added, a.Addr)
		}
	}
	if len(added) == 0 {
		return nil
	}

	iface, err := m.db.GetInterface(ctx, new.InterfaceIdentifier)
	if err != nil {
		return fmt.Errorf("unable to find interface %s: %w", new.InterfaceIdentifier, err)
	}
	for _, a := range iface.Addresses {
		if added[a.Addr] {
			return fmt.Errorf("address %s belongs to interface %s: %w", a.Addr, iface.Identifier,
				domain.ErrDuplicateEntry)
		}
	}

	peers, err := m.db.GetInterfacePeers(ctx, new.InterfaceIdentifier)
	if err != nil {
		return fmt.Errorf("failed to load peers of interface %s: %w", new.InterfaceIdentifier, err)
	}
	for _, p := range peers {
		if p.Identifier == new.Identifier {
			continue
		}
		for _, a := range p.Interface.Addresses {
			if added[a.Addr] {
				return fmt.Errorf("address %s is already used by peer %s (%s): %w", a.Addr, p.DisplayName,
					p.Identifier, domain.ErrDuplicateEntry)
			}
		}
	}

	return nil
}

func (m Manager) validatePeerModifications(ctx context.Context, old, new *domain.Peer) error {
	if old != nil && old.IsDynamic {
		return fmt.Errorf("cannot modify dynamic peer: %w", domain.ErrInvalidData)
	}

	currentUser := domain.GetUserInfo(ctx)

	if !currentUser.IsAdmin && !m.cfg.Core.SelfProvisioningAllowed {
		return domain.ErrNoPermission
	}

	if new != nil {
		if err := m.validatePeerAddresses(ctx, old, new); err != nil {
			return err
		}
		return m.validatePeer(ctx, new)
	}

	return nil
}

func (m Manager) validatePeerCreation(ctx context.Context, _, new *domain.Peer) error {
	currentUser := domain.GetUserInfo(ctx)

	if new.Identifier == "" {
		return fmt.Errorf("invalid peer identifier: %w", domain.ErrInvalidData)
	}

	if !currentUser.IsAdmin && !m.cfg.Core.SelfProvisioningAllowed {
		return domain.ErrNoPermission
	}

	_, err := m.db.GetInterface(ctx, new.InterfaceIdentifier)
	if err != nil {
		return fmt.Errorf("invalid interface: %w", domain.ErrInvalidData)
	}

	if err := new.ValidateKeys(); err != nil {
		return err
	}

	if err := m.validatePeerAddresses(ctx, nil, new); err != nil {
		return err
	}

	return m.validatePeer(ctx, new)
}

func (m Manager) validatePeerDeletion(ctx context.Context, peer *domain.Peer) error {
	if peer != nil && peer.IsDynamic {
		return fmt.Errorf("cannot delete dynamic peer: %w", domain.ErrInvalidData)
	}

	currentUser := domain.GetUserInfo(ctx)

	if !currentUser.IsAdmin && !m.cfg.Core.SelfProvisioningAllowed {
		return domain.ErrNoPermission
	}

	return nil
}

func (m Manager) checkInterfaceAccess(ctx context.Context, id domain.InterfaceIdentifier) error {
	user := domain.GetUserInfo(ctx)
	if user.IsAdmin {
		return nil
	}

	iface, err := m.db.GetInterface(ctx, id)
	if err != nil {
		return fmt.Errorf("failed to get interface %s: %w", id, err)
	}

	if !iface.IsUserAllowed(user.Id, m.cfg) {
		return fmt.Errorf("user %s is not allowed to access interface %s: %w", user.Id, id, domain.ErrNoPermission)
	}

	return nil
}

func (m Manager) prepareDefaultPeer(ctx context.Context, iface *domain.Interface, user *domain.User) (
	*domain.Peer,
	error,
) {
	if !iface.CreateDefaultPeers() || !user.CreateDefaultPeers() {
		return nil, nil
	}

	userPeers, err := m.db.GetUserPeers(ctx, user.Identifier)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve existing peers prior to default peer creation: %w", err)
	}

	peerAlreadyCreated := slices.ContainsFunc(userPeers, func(peer domain.Peer) bool {
		// Ignore the AutomaticallyCreated flag on the peer.
		// If a user already has a peer for a given interface, no default peer should be created.
		return peer.InterfaceIdentifier == iface.Identifier
	})
	if peerAlreadyCreated {
		return nil, nil // skip creation if a peer already exists for this interface
	}

	realm, err := m.userRealm(ctx, iface.Identifier, user.Identifier)
	if err != nil {
		return nil, err
	}
	peer, err := m.preparePeer(ctx, iface.Identifier, realm)
	if err != nil {
		return nil, fmt.Errorf("failed to create default peer for interface %s: %w", iface.Identifier, err)
	}

	peer.UserIdentifier = user.Identifier
	peer.Notes = fmt.Sprintf("Default peer created for user %s", user.Identifier)
	peer.AutomaticallyCreated = true
	peer.GenerateDisplayName("Default")

	return peer, nil
}

// endregion helper-functions
