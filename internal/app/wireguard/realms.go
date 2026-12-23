package wireguard

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/h44z/wg-portal/internal"
	"github.com/h44z/wg-portal/internal/app"
	"github.com/h44z/wg-portal/internal/app/audit"
	"github.com/h44z/wg-portal/internal/domain"
)

// GetRealms returns the realms of all server interfaces, the main realm first.
func (m Manager) GetRealms(ctx context.Context) ([]domain.RealmInfo, error) {
	if err := domain.ValidateAdminAccessRights(ctx); err != nil {
		return nil, err
	}
	interfaces, err := m.db.GetAllInterfaces(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to load interfaces: %w", err)
	}
	realms, err := m.db.GetRealms(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to load realms: %w", err)
	}

	var out []domain.RealmInfo
	for _, iface := range interfaces {
		if iface.Type != domain.InterfaceTypeServer {
			continue
		}
		own := interfaceRealms(realms, iface.Identifier)
		for _, r := range append([]domain.Realm{{InterfaceIdentifier: iface.Identifier,
			SubnetsStr: iface.PeerDefNetworkStr}}, own...) {
			info := domain.RealmInfo{Realm: r}
			peers, err := m.db.GetInterfacePeers(ctx, iface.Identifier)
			if err != nil {
				return nil, fmt.Errorf("failed to load peers of %s: %w", iface.Identifier, err)
			}
			for _, p := range peers {
				if peerRealm(own, p.Interface.Addresses) == r.Id {
					info.Peers++
				}
			}
			for _, s := range r.Subnets() {
				if !s.IsV4() {
					continue
				}
				used, err := m.usedAddresses(ctx, s, own, r.Id)
				if err != nil {
					return nil, err
				}
				for ip := s.NextAddr(); s.Contains(ip); ip = ip.NextAddr() {
					if !used(ip) {
						info.Free++
					}
				}
			}
			out = append(out, info)
		}
	}
	return out, nil
}

func interfaceRealms(realms []domain.Realm, id domain.InterfaceIdentifier) []domain.Realm {
	var own []domain.Realm
	for _, r := range realms {
		if r.InterfaceIdentifier == id {
			own = append(own, r)
		}
	}
	return own
}

// peerRealm returns the id of the realm the addresses are in, "" for the main realm.
func peerRealm(realms []domain.Realm, addresses []domain.Cidr) string {
	for _, r := range realms {
		if slices.ContainsFunc(addresses, r.Contains) {
			return r.Id
		}
	}
	return ""
}

// SaveRealm creates (empty id) a realm, or updates the name and users of an existing one. Without a subnet a new realm
// gets the next free one; with one it adopts the peers that already have addresses in it.
func (m Manager) SaveRealm(ctx context.Context, in *domain.Realm) (*domain.Realm, error) {
	if err := domain.ValidateAdminAccessRights(ctx); err != nil {
		return nil, err
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return nil, fmt.Errorf("%w: a realm needs a name", domain.ErrInvalidData)
	}
	realms, err := m.db.GetRealms(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to load realms: %w", err)
	}

	realm := domain.Realm{InterfaceIdentifier: in.InterfaceIdentifier, CreatedAt: time.Now()}
	if in.Id != "" {
		i := slices.IndexFunc(realms, func(r domain.Realm) bool { return r.Id == in.Id })
		if i < 0 {
			return nil, domain.ErrNotFound
		}
		realm = realms[i]
	}
	for _, r := range interfaceRealms(realms, realm.InterfaceIdentifier) {
		if r.Id == in.Id {
			continue
		}
		if r.Name == in.Name {
			return nil, fmt.Errorf("%w: there already is a realm %q", domain.ErrInvalidData, in.Name)
		}
		for _, u := range in.Users {
			if slices.Contains(r.Users, u) {
				return nil, fmt.Errorf("%w: user %s already is in the realm %q", domain.ErrInvalidData, u, r.Name)
			}
		}
	}
	realm.Name, realm.Users = in.Name, in.Users
	slices.Sort(realm.Users)
	realm.Users = slices.Compact(realm.Users)

	iface, err := m.db.GetInterface(ctx, realm.InterfaceIdentifier)
	if err != nil {
		return nil, fmt.Errorf("unable to find interface %s: %w", realm.InterfaceIdentifier, err)
	}
	if realm.Id == "" {
		if err := m.newRealmSubnet(ctx, iface, realms, &realm, in.SubnetsStr); err != nil {
			return nil, err
		}
		raw := make([]byte, 8)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		realm.Id = hex.EncodeToString(raw)
	}
	if err := m.db.SaveRealm(ctx, &realm); err != nil {
		return nil, fmt.Errorf("failed to save realm: %w", err)
	}
	m.realmChanged(ctx, iface, fmt.Sprintf("realm %q saved: subnets %s, %d users", realm.Name, realm.SubnetsStr,
		len(realm.Users)))
	return &realm, nil
}

// newRealmSubnet sets the first subnet of a new realm and adds its server address to the interface.
func (m Manager) newRealmSubnet(ctx context.Context, iface *domain.Interface, realms []domain.Realm,
	realm *domain.Realm, wanted string) error {
	if iface.Type != domain.InterfaceTypeServer {
		return fmt.Errorf("%w: realms need a server interface", domain.ErrInvalidData)
	}
	if slices.ContainsFunc(iface.Addresses, func(a domain.Cidr) bool { return !a.IsV4() }) {
		return fmt.Errorf("%w: realms do not isolate IPv6, and %s has an IPv6 address", domain.ErrInvalidData,
			iface.Identifier)
	}

	if wanted = strings.TrimSpace(wanted); wanted != "" {
		prefix, err := netip.ParsePrefix(wanted)
		if err != nil || !prefix.Addr().Is4() || prefix.Bits() < 16 || prefix.Bits() > 30 {
			return fmt.Errorf("%w: %q is not an IPv4 subnet between /16 and /30", domain.ErrInvalidData, wanted)
		}
		subnet := domain.CidrFromPrefix(prefix.Masked())
		for _, r := range realms {
			for _, s := range r.Subnets() {
				if s.Prefix().Overlaps(subnet.Prefix()) {
					return fmt.Errorf("%w: %s overlaps the realm %q", domain.ErrInvalidData, subnet, r.Name)
				}
			}
		}
		// the whole main network, or the server's own address, must not move into a realm
		defaults, _ := domain.CidrsFromString(iface.PeerDefNetworkStr)
		for _, d := range defaults {
			if subnet.Contains(d.NetworkAddr()) {
				return fmt.Errorf("%w: %s is the default peer network of %s", domain.ErrInvalidData, subnet,
					iface.Identifier)
			}
		}
		realm.SubnetsStr = subnet.String()
	} else {
		subnet, err := m.nextSubnet(ctx, iface, realms, iface.PeerDefNetworkStr)
		if err != nil {
			return err
		}
		realm.SubnetsStr = subnet.String()
	}
	added, err := m.addInterfaceAddress(ctx, iface, realm.Subnets()[0])
	if err != nil || !added {
		return err
	}
	if _, err := m.saveInterface(ctx, iface); err != nil {
		return fmt.Errorf("failed to add %s to %s: %w", realm.SubnetsStr, iface.Identifier, err)
	}
	return nil
}

// DeleteRealm deletes a realm that has no peers left.
func (m Manager) DeleteRealm(ctx context.Context, id string) error {
	if err := domain.ValidateAdminAccessRights(ctx); err != nil {
		return err
	}
	realms, err := m.db.GetRealms(ctx)
	if err != nil {
		return fmt.Errorf("failed to load realms: %w", err)
	}
	i := slices.IndexFunc(realms, func(r domain.Realm) bool { return r.Id == id })
	if i < 0 {
		return domain.ErrNotFound
	}
	realm := realms[i]
	iface, peers, err := m.db.GetInterfaceAndPeers(ctx, realm.InterfaceIdentifier)
	if err != nil {
		return fmt.Errorf("unable to find interface %s: %w", realm.InterfaceIdentifier, err)
	}
	// the server addresses that were added for it; peers in a subnet the interface has anyway just join the main realm
	own := domain.Realm{SubnetsStr: domain.CidrsToString(slices.DeleteFunc(realm.Subnets(), func(s domain.Cidr) bool {
		return !slices.ContainsFunc(iface.Addresses, func(a domain.Cidr) bool { return a.NetworkAddr() == s })
	}))}
	for _, p := range peers {
		if slices.ContainsFunc(p.Interface.Addresses, own.Contains) {
			return fmt.Errorf("%w: the subnet %s is removed with the realm, but still has peers, for example %s",
				domain.ErrInvalidData, own.SubnetsStr, p.DisplayName)
		}
	}
	if err := m.db.DeleteRealm(ctx, id); err != nil {
		return fmt.Errorf("failed to delete realm: %w", err)
	}
	subnets := own.Subnets()
	n := len(iface.Addresses)
	iface.Addresses = slices.DeleteFunc(iface.Addresses, func(a domain.Cidr) bool {
		return slices.Contains(subnets, a.NetworkAddr())
	})
	if len(iface.Addresses) != n {
		if _, err := m.saveInterface(ctx, iface); err != nil {
			return fmt.Errorf("failed to remove the realm's addresses from %s: %w", iface.Identifier, err)
		}
	}
	m.realmChanged(ctx, iface, fmt.Sprintf("realm %q deleted", realm.Name))
	return nil
}

func (m Manager) realmChanged(ctx context.Context, iface *domain.Interface, detail string) {
	slog.InfoContext(ctx, detail, "interface", iface.Identifier)
	m.bus.Publish(app.TopicAuditInterfaceChanged, domain.AuditEventWrapper[audit.InterfaceEvent]{
		Ctx:   ctx,
		Event: audit.InterfaceEvent{Interface: *iface, Action: "realm", Detail: detail},
	})
	m.bus.Publish(app.TopicRealmsChanged)
}

// userRealm returns the realm of the interface the user is assigned to, nil for the main realm.
func (m Manager) userRealm(ctx context.Context, id domain.InterfaceIdentifier, user domain.UserIdentifier) (
	*domain.Realm, error) {
	realms, err := m.db.GetRealms(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to load realms: %w", err)
	}
	for _, r := range interfaceRealms(realms, id) {
		if slices.Contains(r.Users, user) {
			return &r, nil
		}
	}
	return nil, nil
}

// freshAddresses returns an unused address per IP family: from the realm, or from the interface's default networks if
// realm is nil. If all IPv4 subnets are full, the realm gets another one.
func (m Manager) freshAddresses(ctx context.Context, iface *domain.Interface, realm *domain.Realm) (
	[]domain.Cidr, error) {
	realmId, subnetsStr := "", iface.PeerDefNetworkStr
	if realm != nil {
		realmId, subnetsStr = realm.Id, realm.SubnetsStr
	}
	if subnetsStr == "" {
		return []domain.Cidr{}, nil // cannot suggest new ip addresses if there is no subnet
	}
	subnets, err := domain.CidrsFromString(subnetsStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse default network address: %w", err)
	}
	realms, err := m.db.GetRealms(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to load realms: %w", err)
	}

	var ips []domain.Cidr
	v4, v6 := domain.CidrsPerFamily(subnets)
	for _, family := range [][]domain.Cidr{v4, v6} {
		if len(family) == 0 {
			continue
		}
		ip, ok, err := m.freeAddress(ctx, family, realms, realmId)
		if err != nil {
			return nil, err
		}
		if !ok && family[0].IsV4() && iface.Type == domain.InterfaceTypeServer {
			subnet, err := m.addSubnet(ctx, iface, realms, realm)
			if err != nil {
				return nil, err
			}
			if ip, ok, err = m.freeAddress(ctx, []domain.Cidr{subnet}, realms, realmId); err != nil {
				return nil, err
			}
		}
		if !ok {
			return nil, fmt.Errorf("ip space on subnet %s is exhausted", domain.CidrsToString(family))
		}
		ips = append(ips, ip.HostAddr())
	}
	return ips, nil
}

// freeAddress returns the lowest free address of the first subnet that has one, false if all are full.
func (m Manager) freeAddress(ctx context.Context, subnets []domain.Cidr, realms []domain.Realm, realmId string) (
	domain.Cidr, bool, error) {
	for _, s := range subnets {
		used, err := m.usedAddresses(ctx, s, realms, realmId)
		if err != nil {
			return domain.Cidr{}, false, err
		}
		for ip := s.NextAddr(); s.Contains(ip); ip = ip.NextAddr() { // never on into the next subnet
			if !used(ip) {
				return ip, true, nil
			}
		}
	}
	return domain.Cidr{}, false, nil
}

// usedAddresses reports which addresses of the subnet are not available for realmId: taken by an interface or a peer,
// the broadcast address, or in another realm (the default network may be larger than the main realm).
func (m Manager) usedAddresses(ctx context.Context, subnet domain.Cidr, realms []domain.Realm, realmId string) (
	func(domain.Cidr) bool, error) {
	existing, err := m.db.GetUsedIpsPerSubnet(ctx, []domain.Cidr{subnet})
	if err != nil {
		return nil, fmt.Errorf("failed to get existing IP addresses: %w", err)
	}
	used := make(map[string]bool, len(existing[subnet])+1)
	for _, ip := range existing[subnet] {
		used[ip.Addr] = true
	}
	if subnet.IsV4() && subnet.NetLength < 31 {
		used[subnet.BroadcastAddr().Addr] = true
	}
	var foreign []netip.Prefix
	for _, r := range realms {
		if r.Id != realmId {
			for _, s := range r.Subnets() {
				foreign = append(foreign, s.Prefix())
			}
		}
	}
	return func(ip domain.Cidr) bool {
		addr := ip.Prefix().Addr()
		return used[ip.Addr] || slices.ContainsFunc(foreign, func(p netip.Prefix) bool { return p.Contains(addr) })
	}, nil
}

// addSubnet gives a full realm (nil: the main one) the next free subnet.
// shortcut: no lock, two parallel requests for the last address may add a subnet each; both stay usable
func (m Manager) addSubnet(ctx context.Context, iface *domain.Interface, realms []domain.Realm, realm *domain.Realm) (
	domain.Cidr, error) {
	current := iface.PeerDefNetworkStr
	if realm != nil {
		current = realm.SubnetsStr
	}
	subnet, err := m.nextSubnet(ctx, iface, realms, current)
	if err != nil {
		return domain.Cidr{}, err
	}
	name := "main"
	if realm == nil {
		iface.PeerDefNetworkStr += "," + subnet.String()
		iface.PeerDefAllowedIPsStr = withSubnets(iface.PeerDefAllowedIPsStr, []domain.Cidr{subnet})
	}
	added, err := m.addInterfaceAddress(ctx, iface, subnet)
	if err != nil {
		return domain.Cidr{}, err
	}
	if realm == nil || added {
		if _, err := m.saveInterface(ctx, iface); err != nil {
			return domain.Cidr{}, fmt.Errorf("failed to add %s to %s: %w", subnet, iface.Identifier, err)
		}
	}
	if realm != nil {
		name = realm.Name
		realm.SubnetsStr += "," + subnet.String()
		if err := m.db.SaveRealm(ctx, realm); err != nil {
			return domain.Cidr{}, fmt.Errorf("failed to add %s to realm %s: %w", subnet, realm.Name, err)
		}
	}
	m.realmChanged(ctx, iface, fmt.Sprintf("realm %q is full, added the subnet %s", name, subnet))
	return subnet, nil
}

// nextSubnet returns the next free IPv4 subnet after the last one of current, and of its size.
func (m Manager) nextSubnet(ctx context.Context, iface *domain.Interface, realms []domain.Realm, current string) (
	domain.Cidr, error) {
	subnets, err := domain.CidrsFromString(current)
	if err != nil {
		return domain.Cidr{}, fmt.Errorf("failed to parse subnets %q: %w", current, err)
	}
	v4, _ := domain.CidrsPerFamily(subnets)
	if len(v4) == 0 {
		return domain.Cidr{}, fmt.Errorf("%w: %s has no IPv4 default peer network", domain.ErrInvalidData,
			iface.Identifier)
	}

	var taken []netip.Prefix
	add := func(cidrs []domain.Cidr) {
		for _, c := range domain.StripDefaultRoutes(cidrs) {
			taken = append(taken, c.Prefix().Masked())
		}
	}
	for _, r := range realms {
		add(r.Subnets())
	}
	interfaces, err := m.db.GetAllInterfaces(ctx)
	if err != nil {
		return domain.Cidr{}, fmt.Errorf("failed to load interfaces: %w", err)
	}
	for _, other := range interfaces {
		defaults, _ := domain.CidrsFromString(other.PeerDefNetworkStr)
		add(defaults)
		if other.Identifier != iface.Identifier {
			add(other.Addresses)
		}
		peers, err := m.db.GetInterfacePeers(ctx, other.Identifier)
		if err != nil {
			return domain.Cidr{}, fmt.Errorf("failed to load peers of %s: %w", other.Identifier, err)
		}
		add(other.GetAllowedIPs(peers)) // addresses and the networks behind peers
	}
	last := v4[len(v4)-1]
	subnet, ok := domain.NextFreeSubnet(domain.CidrFromPrefix(last.Prefix().Masked()), taken)
	if !ok {
		return domain.Cidr{}, fmt.Errorf("there is no free subnet after %s", last)
	}
	return subnet, nil
}

// addInterfaceAddress makes the server reachable in the subnet: its lowest free address becomes an interface address,
// unless one of the interface's networks already covers the subnet. The caller saves the interface if it returns true.
func (m Manager) addInterfaceAddress(ctx context.Context, iface *domain.Interface, subnet domain.Cidr) (bool, error) {
	if slices.ContainsFunc(iface.Addresses, func(a domain.Cidr) bool {
		return a.NetLength <= subnet.NetLength && a.Prefix().Masked().Contains(subnet.Prefix().Addr())
	}) {
		return false, nil
	}
	ip, ok, err := m.freeAddress(ctx, []domain.Cidr{subnet}, nil, "")
	if err != nil {
		return false, err
	}
	if !ok {
		return false, fmt.Errorf("%w: %s has no free address for the server", domain.ErrInvalidData, subnet)
	}
	iface.Addresses = append(iface.Addresses, ip)
	return true, nil
}

// withSubnets adds the subnets that a comma separated list of allowed IPs does not cover yet.
func withSubnets(allowedIPs string, subnets []domain.Cidr) string {
	list := internal.SliceString(allowedIPs)
	have, err := domain.CidrsFromString(allowedIPs)
	if err != nil {
		return allowedIPs
	}
	for _, s := range subnets {
		if !slices.ContainsFunc(have, func(h domain.Cidr) bool {
			return h.NetLength <= s.NetLength && h.Prefix().Masked().Contains(s.Prefix().Addr())
		}) {
			list = append(list, s.String())
		}
	}
	return internal.SliceToString(list)
}
