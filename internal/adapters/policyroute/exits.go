package policyroute

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/h44z/wg-portal/internal/domain"
)

const exitLinkPrefix = "wgx" // wgx<slot>, one per exit, see docs/design/jumpers.md

func exitLinkName(slot int) string { return exitLinkPrefix + strconv.Itoa(slot) }

// linkNumber returns the slot or mesh index of a wgx or wgm interface name.
func linkNumber(prefix, name string) (int, bool) {
	rest, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	return n, err == nil && n >= 1 && n <= domain.MaxExitSlot
}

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
				exitLinks[e.Slot] = link
			}
		}
	}
	return exitLinks, deleteLinks(exitLinkPrefix, exitLinks)
}

// deleteLinks deletes the WireGuard interfaces named prefix<n> that are not in keep.
func deleteLinks(prefix string, keep map[int]netlink.Link) error {
	all, err := netlink.LinkList()
	if err != nil {
		return fmt.Errorf("ip link list: %w", err)
	}
	for _, l := range all {
		n, ok := linkNumber(prefix, l.Attrs().Name)
		if !ok || l.Type() != "wireguard" || keep[n] != nil {
			continue
		}
		if err := netlink.LinkDel(l); err != nil {
			return fmt.Errorf("ip link del %s: %w", l.Attrs().Name, err)
		}
		slog.Info("policyroute: removed interface", "interface", l.Attrs().Name)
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
		slot, ok := linkNumber(exitLinkPrefix, d.Name)
		for _, p := range d.Peers {
			if ok && !p.LastHandshakeTime.IsZero() && time.Since(p.LastHandshakeTime) < domain.ExitHandshakeFresh {
				usable[slot] = true
			}
		}
	}
	return usable
}
