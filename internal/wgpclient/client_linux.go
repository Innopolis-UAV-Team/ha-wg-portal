//go:build linux

package wgpclient

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os/exec"
	"reflect"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
)

// Client mode on Linux: wgp0 by netlink + wgctrl, the allowed IPs as routes in the main table, DNS by resolvectl.
//
// Debugging: wg show wgp0; ip route show dev wgp0; resolvectl status wgp0; journalctl -u wgp-client.

type linuxTunnel struct {
	cfg  *Config
	last *tunnelSpec // what was applied to the current wgp0
}

func newTunnel(cfg *Config) tunnel { return &linuxTunnel{cfg: cfg} }

func (t *linuxTunnel) apply(s tunnelSpec, newSession bool) error {
	link, err := netlink.LinkByName(tunnelName)
	if err != nil {
		attrs := netlink.NewLinkAttrs()
		attrs.Name = tunnelName
		if err := netlink.LinkAdd(&netlink.GenericLink{LinkAttrs: attrs, LinkType: "wireguard"}); err != nil {
			return fmt.Errorf("ip link add %s: %w", tunnelName, err)
		}
		if link, err = netlink.LinkByName(tunnelName); err != nil {
			return err
		}
		t.last = nil
		slog.Info("created "+tunnelName, "endpoint", s.Endpoint)
	}
	if !newSession && t.last != nil && reflect.DeepEqual(*t.last, s) {
		return nil
	}
	created := t.last == nil

	if link.Attrs().MTU != s.Mtu {
		if err := netlink.LinkSetMTU(link, s.Mtu); err != nil {
			return fmt.Errorf("mtu %d: %w", s.Mtu, err)
		}
	}
	for _, a := range t.cfg.Addresses {
		addr := &netlink.Addr{IPNet: &net.IPNet{IP: a.Addr().AsSlice(), Mask: net.CIDRMask(a.Bits(), a.Addr().BitLen())}}
		if err := netlink.AddrReplace(link, addr); err != nil {
			return fmt.Errorf("ip addr replace %s: %w", addr, err)
		}
	}
	devCfg, err := deviceConfig(t.cfg, s, newSession || created)
	if err != nil {
		return err
	}
	wg, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("wgctrl: %w", err)
	}
	defer wg.Close()
	if err := wg.ConfigureDevice(tunnelName, devCfg); err != nil {
		return fmt.Errorf("configure %s: %w", tunnelName, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("ip link set %s up: %w", tunnelName, err)
	}
	if err := setRoutes(link, s.AllowedIps); err != nil {
		return err
	}
	if created {
		setDns(t.cfg.Dns)
	}
	t.last = &s
	return nil
}

// setRoutes keeps exactly the allowed IPs as routes dev wgp0 in the main table.
func setRoutes(link netlink.Link, allowed []netip.Prefix) error {
	keep := map[string]bool{}
	for _, p := range allowed {
		dst := &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
		r := netlink.Route{LinkIndex: link.Attrs().Index, Dst: dst, Scope: unix.RT_SCOPE_LINK}
		if err := netlink.RouteReplace(&r); err != nil {
			if p.Addr().Is6() {
				slog.Warn("ip -6 route failed, IPv6 is not tunnelled", "route", p, "error", err)
				continue
			}
			return fmt.Errorf("ip route replace %s dev %s: %w", p, tunnelName, err)
		}
		keep[dst.String()] = true
	}
	routes, err := netlink.RouteList(link, netlink.FAMILY_ALL)
	if err != nil {
		return fmt.Errorf("ip route list dev %s: %w", tunnelName, err)
	}
	for _, r := range routes {
		if r.Dst != nil && r.Protocol != unix.RTPROT_KERNEL && !keep[r.Dst.String()] {
			_ = netlink.RouteDel(&r)
		}
	}
	return nil
}

// setDns makes wgp0's DNS servers the default for every lookup (~.), as wg-quick does with resolvconf.
func setDns(dns []string) {
	var servers []string
	domains := []string{"~."}
	for _, d := range dns {
		if _, err := netip.ParseAddr(d); err == nil {
			servers = append(servers, d)
		} else {
			domains = append(domains, d)
		}
	}
	if len(servers) == 0 {
		return
	}
	for _, args := range [][]string{append([]string{"dns", tunnelName}, servers...),
		append([]string{"domain", tunnelName}, domains...)} {
		if out, err := exec.Command("resolvectl", args...).CombinedOutput(); err != nil {
			slog.Warn("resolvectl failed, DNS is not set", "args", args, "error", err,
				"output", strings.TrimSpace(string(out)))
		}
	}
}

func (t *linuxTunnel) endpoint() (netip.AddrPort, error) { return deviceEndpoint() }

func (t *linuxTunnel) localPrefixes() []netip.Prefix {
	addrs, err := netlink.AddrList(nil, netlink.FAMILY_ALL)
	if err != nil {
		slog.Warn("ip addr list failed", "error", err)
		return nil
	}
	own, _ := netlink.LinkByName(tunnelName)
	var out []netip.Prefix
	for _, a := range addrs {
		if own != nil && a.LinkIndex == own.Attrs().Index {
			continue
		}
		ip, ok := netip.AddrFromSlice(a.IP)
		ones, _ := a.Mask.Size()
		if ok {
			out = append(out, netip.PrefixFrom(ip.Unmap(), ones).Masked())
		}
	}
	return out
}

func (t *linuxTunnel) remove() error {
	t.last = nil
	link, err := netlink.LinkByName(tunnelName)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(err, &notFound) {
			return nil
		}
		return err
	}
	return netlink.LinkDel(link)
}
