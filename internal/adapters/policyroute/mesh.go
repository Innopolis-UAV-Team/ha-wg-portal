package policyroute

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strconv"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/h44z/wg-portal/internal/domain"
)

const (
	meshLinkPrefix = domain.MeshLinkPrefix
	meshDefaultMtu = 1420
	meshKeepalive  = 25 * time.Second
)

func meshLinkName(index int) string { return meshLinkPrefix + strconv.Itoa(index) }

// applyMeshLinks creates and configures wgm<j> for every other jumper j in spec.MeshLinks and deletes the other wgm
// interfaces. It returns the links by mesh index.
func (c *Controller) applyMeshLinks(spec domain.PolicySpec, links map[string]netlink.Link) (map[int]netlink.Link,
	error) {
	meshLinks := map[int]netlink.Link{}
	if spec.HasOverlay() && spec.MeshIndex > 0 && spec.MeshKey != "" && len(spec.MeshLinks) > 0 {
		key, err := wgtypes.ParseKey(spec.MeshKey)
		if err != nil {
			return nil, fmt.Errorf("mesh key: %w", err)
		}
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
			cfg, err := meshConfig(key, spec.MeshIndex, l, dev.Peers)
			if err != nil {
				return nil, fmt.Errorf("mesh interface %s: %w", name, err)
			}
			if err := wg.ConfigureDevice(name, cfg); err != nil {
				return nil, fmt.Errorf("mesh interface %s: %w", name, err)
			}
			if err := netlink.LinkSetUp(link); err != nil {
				return nil, fmt.Errorf("ip link set %s up: %w", name, err)
			}
			src := &netlink.Addr{IPNet: hostNet(domain.MeshSourceIp(spec.MeshIndex))}
			if err := netlink.AddrReplace(link, src); err != nil {
				return nil, fmt.Errorf("ip addr replace %s dev %s: %w", src.IPNet, name, err)
			}
			meshLinks[l.Index] = link
		}
	}
	return meshLinks, deleteLinks(meshLinkPrefix, domain.MeshPortBase, meshLinks)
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
// other jumper at its PublicIp:MeshPortBase + self. Other peers are removed; the peer is updated in place, never
// replaced, so its session survives.
func meshConfig(key wgtypes.Key, self int, l domain.PolicyMeshLink, existing []wgtypes.Peer) (wgtypes.Config,
	error) {
	pub, err := wgtypes.ParseKey(l.PublicKey)
	if err != nil {
		return wgtypes.Config{}, fmt.Errorf("mesh public key of jumper %d: %w", l.Index, err)
	}
	ip := net.ParseIP(l.Ip)
	if ip == nil {
		return wgtypes.Config{}, fmt.Errorf("public IP %q of jumper %d is invalid", l.Ip, l.Index)
	}
	var peers []wgtypes.PeerConfig
	for _, p := range existing {
		if p.PublicKey != pub {
			peers = append(peers, wgtypes.PeerConfig{PublicKey: p.PublicKey, Remove: true})
		}
	}
	keepalive := meshKeepalive
	peers = append(peers, wgtypes.PeerConfig{PublicKey: pub,
		Endpoint:                    &net.UDPAddr{IP: ip, Port: domain.MeshPortBase + self},
		PersistentKeepaliveInterval: &keepalive, ReplaceAllowedIPs: true,
		AllowedIPs: []net.IPNet{*defaultDst(families[0]), *defaultDst(families[1])}})
	port := domain.MeshPortBase + l.Index
	return wgtypes.Config{PrivateKey: &key, ListenPort: &port, Peers: peers}, nil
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
