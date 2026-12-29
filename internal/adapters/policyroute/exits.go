package policyroute

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/h44z/wg-portal/internal/domain"
)

const exitLinkPrefix = domain.ExitLinkPrefix

func exitLinkName(slot int) string { return exitLinkPrefix + strconv.Itoa(slot) }

// applyExitLinks creates and configures wgx<slot> for every exit of an interface that is present, and deletes the
// other wgx interfaces. It returns the links by slot.
func (c *Controller) applyExitLinks(spec domain.PolicySpec, links map[string]netlink.Link) (map[int]netlink.Link,
	error) {
	exitLinks := map[int]netlink.Link{}
	if spec.HasExits() {
		wg, err := wgctrl.New()
		if err != nil {
			return nil, fmt.Errorf("wgctrl: %w", err)
		}
		defer wg.Close()
		for _, pi := range spec.Interfaces {
			parent, ok := links[pi.Name]
			if !ok {
				continue
			}
			for _, e := range pi.Exits {
				link, err := ensureExitLink(wg, pi, e, parent.Attrs().MTU)
				if err != nil {
					return nil, fmt.Errorf("exit interface %s: %w", exitLinkName(e.Slot), err)
				}
				// Replies to a client that moved to another jumper leave through wgm. Even the loose rp_filter drops
				// them if the interface they came in by has no address.
				if spec.MeshIndex > 0 {
					if err := setMeshSource(link, spec.MeshIndex); err != nil {
						return nil, err
					}
				}
				exitLinks[e.Slot] = link
			}
		}
	}
	return exitLinks, deleteLinks(exitLinkPrefix, exitLinks, domain.ExitPortBase)
}

// deleteLinks deletes our WireGuard interfaces prefix<n> that are not in keep: ours listen on a portBase+n. Another
// interface with such a name, e.g. the admin's own, is left alone.
func deleteLinks(prefix string, keep map[int]netlink.Link, portBases ...int) error {
	all, err := netlink.LinkList()
	if err != nil {
		return fmt.Errorf("ip link list: %w", err)
	}
	var wg *wgctrl.Client
	defer func() {
		if wg != nil {
			_ = wg.Close()
		}
	}()
	for _, l := range all {
		name := l.Attrs().Name
		n, ok := domain.PolicyLinkNumber(prefix, name)
		if !ok || l.Type() != "wireguard" || keep[n] != nil {
			continue
		}
		if wg == nil {
			if wg, err = wgctrl.New(); err != nil {
				return fmt.Errorf("wgctrl: %w", err)
			}
		}
		dev, err := wg.Device(name)
		if err != nil {
			return fmt.Errorf("wg show %s: %w", name, err)
		}
		if !slices.Contains(portBases, dev.ListenPort-n) {
			slog.Warn("policyroute: not removing a WireGuard interface with a reserved name, it is not ours",
				"interface", name, "listen_port", dev.ListenPort)
			continue
		}
		if err := netlink.LinkDel(l); err != nil {
			return fmt.Errorf("ip link del %s: %w", name, err)
		}
		slog.Info("policyroute: removed interface", "interface", name)
	}
	return nil
}

// ensureExitLink makes wgx<slot> match the exit. It never replaces the peer list, so the session survives.
func ensureExitLink(wg *wgctrl.Client, pi domain.PolicyInterface, e domain.PolicyExit, mtu int) (netlink.Link,
	error) {
	name := exitLinkName(e.Slot)
	link, err := ensureWgLink(name, mtu)
	if err != nil {
		return nil, err
	}

	key, err := wgtypes.ParseKey(pi.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("private key of %s: %w", pi.Name, err)
	}
	pub, err := wgtypes.ParseKey(e.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("public key of the exit: %w", err)
	}
	psk := wgtypes.Key{} // zero: no preshared key
	if e.PresharedKey != "" {
		if psk, err = wgtypes.ParseKey(e.PresharedKey); err != nil {
			return nil, fmt.Errorf("preshared key of the exit: %w", err)
		}
	}
	allowed := []net.IPNet{*defaultDst(families[0])}
	if pi.V6 {
		allowed = append(allowed, *defaultDst(families[1]))
	}
	dev, err := wg.Device(name)
	if err != nil {
		return nil, err
	}
	var peers []wgtypes.PeerConfig
	for _, p := range dev.Peers {
		if p.PublicKey != pub {
			peers = append(peers, wgtypes.PeerConfig{PublicKey: p.PublicKey, Remove: true})
		}
	}
	port := domain.ExitPortBase + e.Slot
	peers = append(peers, wgtypes.PeerConfig{PublicKey: pub, PresharedKey: &psk, ReplaceAllowedIPs: true,
		AllowedIPs: allowed}) // no endpoint: the exit initiates and keeps the tunnel alive
	err = wg.ConfigureDevice(name, wgtypes.Config{PrivateKey: &key, ListenPort: &port, Peers: peers})
	if err != nil {
		return nil, err
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return nil, fmt.Errorf("ip link set up: %w", err)
	}
	return link, nil
}

// ensureWgLink returns the WireGuard interface name with the given MTU, creating it if missing.
func ensureWgLink(name string, mtu int) (netlink.Link, error) {
	link, err := netlink.LinkByName(name)
	if err != nil {
		attrs := netlink.NewLinkAttrs()
		attrs.Name, attrs.MTU = name, mtu
		if err := netlink.LinkAdd(&netlink.GenericLink{LinkAttrs: attrs, LinkType: "wireguard"}); err != nil {
			return nil, fmt.Errorf("ip link add: %w", err)
		}
		if link, err = netlink.LinkByName(name); err != nil {
			return nil, err
		}
		slog.Info("policyroute: created interface", "interface", name)
	}
	if link.Attrs().MTU != mtu {
		if err := netlink.LinkSetMTU(link, mtu); err != nil {
			return nil, fmt.Errorf("mtu %d: %w", mtu, err)
		}
	}
	return link, nil
}

// UsableExitSlots returns the slots whose wgx handshake is younger than domain.ExitHandshakeFresh: the exits this
// jumper can use. Without WireGuard support nothing is usable.
func (c *Controller) UsableExitSlots(context.Context) map[int]bool {
	usable := map[int]bool{}
	wg, err := wgctrl.New()
	if err != nil {
		return usable
	}
	defer wg.Close()
	devices, err := wg.Devices()
	if err != nil {
		slog.Debug("policyroute: cannot list WireGuard devices", "error", err)
		return usable
	}
	for _, d := range devices {
		slot, ok := domain.PolicyLinkNumber(exitLinkPrefix, d.Name)
		for _, p := range d.Peers {
			if ok && !p.LastHandshakeTime.IsZero() && time.Since(p.LastHandshakeTime) < domain.ExitHandshakeFresh {
				usable[slot] = true
			}
		}
	}
	return usable
}
