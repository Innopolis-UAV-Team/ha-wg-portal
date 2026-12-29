package policyroute

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/h44z/wg-portal/internal/awg"
	"github.com/h44z/wg-portal/internal/domain"
)

const (
	meshLinkPrefix = domain.MeshLinkPrefix
	meshDefaultMtu = 1420
	meshKeepalive  = 25 * time.Second
)

// meshAwgLink is everything a mesh link's translator depends on.
type meshAwgLink struct {
	key  wgtypes.Key
	self int
	link domain.PolicyMeshLink
}

func meshLinkName(index int) string { return meshLinkPrefix + strconv.Itoa(index) }

// applyMeshLinks creates and configures wgm<j> for every other jumper j in spec.MeshLinks and deletes the other wgm
// interfaces. It returns the links by mesh index.
func (c *Controller) applyMeshLinks(spec domain.PolicySpec, links map[string]netlink.Link) (map[int]netlink.Link,
	error) {
	meshLinks := map[int]netlink.Link{}
	translators := map[meshAwgLink]bool{} // wanted
	if spec.HasOverlay() && spec.MeshIndex > 0 && spec.MeshKey != "" && len(spec.MeshLinks) > 0 {
		key, err := wgtypes.ParseKey(spec.MeshKey)
		if err != nil {
			return nil, fmt.Errorf("mesh key: %w", err)
		}
		for _, l := range spec.MeshLinks {
			translators[meshAwgLink{key, spec.MeshIndex, l}] = l.Awg
		}
		c.closeMeshAwg(translators) // first, their ports may be needed
		wg, err := wgctrl.New()
		if err != nil {
			return nil, fmt.Errorf("wgctrl: %w", err)
		}
		defer wg.Close()
		mtu := meshMtu(links)
		for _, l := range spec.MeshLinks {
			name := meshLinkName(l.Index)
			link, err := ensureWgLink(name, mtu)
			if err != nil {
				return nil, fmt.Errorf("mesh interface %s: %w", name, err)
			}
			dev, err := wg.Device(name)
			if err != nil {
				return nil, fmt.Errorf("mesh interface %s: %w", name, err)
			}
			var translator *net.UDPAddr
			if l.Awg {
				if dev.ListenPort == domain.MeshPortBase+l.Index { // the translator takes the port over
					port := domain.MeshLocalPortBase + l.Index
					if err := wg.ConfigureDevice(name, wgtypes.Config{ListenPort: &port}); err != nil {
						return nil, fmt.Errorf("mesh interface %s: %w", name, err)
					}
				}
				if translator, err = c.dialMeshAwg(meshAwgLink{key, spec.MeshIndex, l}); err != nil {
					return nil, fmt.Errorf("mesh interface %s: %w", name, err)
				}
			}
			cfg, err := meshConfig(key, spec.MeshIndex, l, translator, dev.Peers)
			if err != nil {
				return nil, fmt.Errorf("mesh interface %s: %w", name, err)
			}
			if err := wg.ConfigureDevice(name, cfg); err != nil {
				return nil, fmt.Errorf("mesh interface %s: %w", name, err)
			}
			if err := netlink.LinkSetUp(link); err != nil {
				return nil, fmt.Errorf("ip link set %s up: %w", name, err)
			}
			if err := setMeshSource(link, spec.MeshIndex); err != nil {
				return nil, err
			}
			meshLinks[l.Index] = link
		}
	}
	c.closeMeshAwg(translators)
	return meshLinks, deleteLinks(meshLinkPrefix, meshLinks, domain.MeshPortBase, domain.MeshLocalPortBase)
}

func setMeshSource(link netlink.Link, index int) error {
	src := &netlink.Addr{IPNet: hostNet(domain.MeshSourceIp(index))}
	if err := netlink.AddrReplace(link, src); err != nil {
		return fmt.Errorf("ip addr replace %s dev %s: %w", src.IPNet, link.Attrs().Name, err)
	}
	return nil
}

func (c *Controller) closeMeshAwg(keep map[meshAwgLink]bool) {
	for l, t := range c.meshAwg {
		if !keep[l] {
			_ = t.Close()
			delete(c.meshAwg, l)
		}
	}
}

// dialMeshAwg returns the endpoint of the link's translator and starts it if it is not running.
func (c *Controller) dialMeshAwg(l meshAwgLink) (*net.UDPAddr, error) {
	t, ok := c.meshAwg[l]
	if !ok {
		pub, err := wgtypes.ParseKey(l.link.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("mesh public key of jumper %d: %w", l.link.Index, err)
		}
		ip, err := netip.ParseAddr(l.link.Ip)
		if err != nil {
			return nil, fmt.Errorf("public IP of jumper %d: %w", l.link.Index, err)
		}
		profile, err := awg.MeshProfile(l.key[:], pub[:])
		if err != nil {
			return nil, err
		}
		jumper := netip.AddrPortFrom(ip.Unmap(), uint16(domain.MeshPortBase+l.self))
		wgm := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(domain.MeshLocalPortBase+l.link.Index))
		if t, err = awg.DialMesh(profile, jumper, domain.MeshPortBase+l.link.Index, wgm); err != nil {
			return nil, fmt.Errorf("awg translator: %w", err)
		}
		c.meshAwg[l] = t
		slog.Info("policyroute: mesh link is disguised (awg)", "interface", meshLinkName(l.link.Index), "jumper", jumper)
	}
	return net.UDPAddrFromAddrPort(t.Addr()), nil
}

// meshMtu is the smallest MTU of the server interfaces, 1420 if none is present.
func meshMtu(links map[string]netlink.Link) int {
	mtu := 0
	for _, l := range links {
		if m := l.Attrs().MTU; m > 0 && (mtu == 0 || m < mtu) {
			mtu = m
		}
	}
	if mtu == 0 {
		return meshDefaultMtu
	}
	return mtu
}

// meshConfig configures wgm<l.Index> on jumper self: it listens on MeshPortBase + l.Index and has one peer, the
// other jumper at its PublicIp:MeshPortBase + self. With a translator, that one has the port and is the endpoint. Other
// peers are removed; the peer is updated in place, never replaced, so its session survives.
func meshConfig(key wgtypes.Key, self int, l domain.PolicyMeshLink, translator *net.UDPAddr, existing []wgtypes.Peer,
) (wgtypes.Config, error) {
	pub, err := wgtypes.ParseKey(l.PublicKey)
	if err != nil {
		return wgtypes.Config{}, fmt.Errorf("mesh public key of jumper %d: %w", l.Index, err)
	}
	ip := net.ParseIP(l.Ip)
	if ip == nil {
		return wgtypes.Config{}, fmt.Errorf("public IP %q of jumper %d is invalid", l.Ip, l.Index)
	}
	port, endpoint := domain.MeshPortBase+l.Index, &net.UDPAddr{IP: ip, Port: domain.MeshPortBase + self}
	if translator != nil {
		port, endpoint = domain.MeshLocalPortBase+l.Index, translator
	}
	var peers []wgtypes.PeerConfig
	for _, p := range existing {
		if p.PublicKey != pub {
			peers = append(peers, wgtypes.PeerConfig{PublicKey: p.PublicKey, Remove: true})
		}
	}
	keepalive := meshKeepalive
	peers = append(peers, wgtypes.PeerConfig{PublicKey: pub,
		Endpoint:                    endpoint,
		PersistentKeepaliveInterval: &keepalive, ReplaceAllowedIPs: true,
		AllowedIPs: []net.IPNet{*defaultDst(families[0]), *defaultDst(families[1])}})
	return wgtypes.Config{PrivateKey: &key, ListenPort: &port, Peers: peers}, nil
}

// MeshHandshakes returns the last handshake of every wgm interface by the other jumper's mesh index, the zero time if
// there was none.
func (c *Controller) MeshHandshakes() (map[int]time.Time, error) {
	wg, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("wgctrl: %w", err)
	}
	defer wg.Close()
	devices, err := wg.Devices()
	if err != nil {
		return nil, fmt.Errorf("list WireGuard devices: %w", err)
	}
	handshakes := map[int]time.Time{}
	for _, d := range devices {
		if index, ok := domain.PolicyLinkNumber(meshLinkPrefix, d.Name); ok && len(d.Peers) == 1 {
			handshakes[index] = d.Peers[0].LastHandshakeTime
		}
	}
	return handshakes, nil
}

// KernelSessions returns the peers with a handshake of the given interfaces and of every wgx interface, read with
// wgctrl. NodeId and UpdatedAt are left to the caller.
func (c *Controller) KernelSessions(_ context.Context, interfaces []string) ([]domain.HaPeerSession, error) {
	wg, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("wgctrl: %w", err)
	}
	defer wg.Close()
	devices, err := wg.Devices()
	if err != nil {
		return nil, fmt.Errorf("list WireGuard devices: %w", err)
	}
	var sessions []domain.HaPeerSession
	for _, d := range devices {
		if _, wgx := domain.PolicyLinkNumber(exitLinkPrefix, d.Name); !wgx && !slices.Contains(interfaces, d.Name) {
			continue
		}
		for _, p := range d.Peers {
			if p.LastHandshakeTime.IsZero() {
				continue
			}
			hs := p.LastHandshakeTime
			s := domain.HaPeerSession{PeerIdentifier: domain.PeerIdentifier(p.PublicKey.String()), LastHandshake: &hs,
				BytesReceived: uint64(p.ReceiveBytes), BytesTransmitted: uint64(p.TransmitBytes)}
			if p.Endpoint != nil {
				s.Endpoint = p.Endpoint.String()
			}
			sessions = append(sessions, s)
		}
	}
	return sessions, nil
}
