//go:build linux && !android

package wgpclient

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl"
)

// Client mode on Linux: one WireGuard interface (wgp0 unless the host names it) by netlink + wgctrl, the allowed IPs
// as routes in the main table (direct_linux.go: other tables while something is direct), DNS by resolvectl. Without WireGuard in the kernel, or when asked, the interface is a
// tun device run by wireguard-go in this process; wgctrl reaches it through its socket in /var/run/wireguard, so
// everything else stays the same.
//
// Debugging: wg show wgp0; ip route show dev wgp0; resolvectl status wgp0; journalctl -u wgp-client.

type linuxTunnel struct {
	cfg       *Config
	name      string
	userspace bool        // always wireguard-go
	last      *TunnelSpec // what was applied to the current interface
	device    io.Closer   // the wireguard-go device of the current interface, nil for a kernel one

	mu      sync.Mutex     // guards the rest: ApplyDirect also runs on the DNS forwarder's goroutines
	allowed []netip.Prefix // of last
	direct  Direct
	dns     []string // the servers and domains set for the current interface, nil: none yet
	chains  bool     // the iptables chains of the direct programs are in place
	no6     bool     // this host cannot route IPv6 into the tunnel, already logged
}

func newTunnel(cfg *Config, name string, userspace bool) Tunnel {
	return &linuxTunnel{cfg: cfg, name: name, userspace: userspace}
}

func (t *linuxTunnel) Apply(s TunnelSpec, newSession bool) error {
	// shortcut: an interface of that name left by a crash is reused even if it is a kernel one and userspace is
	// forced; it is replaced at the next AUTO-HEAL or restart
	link, err := netlink.LinkByName(t.name)
	if err != nil {
		t.closeDevice() // its interface vanished: free its socket for the new one
		t.runHooks("PreUp", t.cfg.PreUp)
		if link, err = t.create(s.Mtu); err != nil {
			return err
		}
		t.last = nil
		slog.Info("created "+t.name, "endpoint", s.Endpoint, "userspace", t.device != nil)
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
	if err := wg.ConfigureDevice(t.name, devCfg); err != nil {
		return fmt.Errorf("configure %s: %w", t.name, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("ip link set %s up: %w", t.name, err)
	}
	if err := t.applyRoutes(link, s.AllowedIps, created); err != nil {
		return err
	}
	if created {
		t.runHooks("PostUp", t.cfg.PostUp)
	}
	t.last = &s
	return nil
}

func (t *linuxTunnel) applyRoutes(link netlink.Link, allowed []netip.Prefix, created bool) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.allowed, t.no6 = allowed, false
	if created {
		t.dns = nil
	}
	return t.route(link, true, false)
}

// runHooks runs wg-quick style hooks with bash, %i replaced by the interface name. Unlike wg-quick a failing hook
// does not stop the tunnel, which retries on its own and would run PreUp again each time; it is logged.
func (t *linuxTunnel) runHooks(kind string, hooks []string) {
	for _, h := range hooks {
		h = strings.ReplaceAll(h, "%i", t.name)
		if out, err := exec.Command("bash", "-c", h).CombinedOutput(); err != nil {
			slog.Warn(kind+" hook failed", "hook", h, "error", err, "output", strings.TrimSpace(string(out)))
		}
	}
}

// create makes the interface: a kernel WireGuard link, or a wireguard-go device if the kernel has no WireGuard
// (EOPNOTSUPP, what it says for an unknown link type after trying to load the module) or userspace is set. Any other
// error, such as EPERM, is returned: a missing capability must not look like a missing module.
func (t *linuxTunnel) create(mtu int) (netlink.Link, error) {
	if !t.userspace {
		attrs := netlink.NewLinkAttrs()
		attrs.Name = t.name
		err := netlink.LinkAdd(&netlink.GenericLink{LinkAttrs: attrs, LinkType: "wireguard"})
		if err == nil {
			return netlink.LinkByName(t.name)
		}
		if !errors.Is(err, unix.EOPNOTSUPP) {
			return nil, fmt.Errorf("ip link add %s: %w", t.name, err)
		}
		slog.Warn("no WireGuard in the kernel, using wireguard-go", "interface", t.name)
	}
	dev, err := startUserspace(t.name, mtu)
	if err != nil {
		return nil, fmt.Errorf("wireguard-go %s: %w", t.name, err)
	}
	t.device = dev
	return netlink.LinkByName(t.name)
}

// userspaceDevice is a wireguard-go device with its UAPI socket, which is how wgctrl configures it.
type userspaceDevice struct {
	dev  *device.Device
	uapi net.Listener
}

func startUserspace(name string, mtu int) (*userspaceDevice, error) {
	tdev, err := tun.CreateTUN(name, mtu)
	if err != nil {
		return nil, err
	}
	logger := &device.Logger{Verbosef: device.DiscardLogf, Errorf: func(format string, args ...any) {
		slog.Warn(fmt.Sprintf(format, args...), "interface", name)
	}}
	dev := device.NewDevice(tdev, conn.NewDefaultBind(), logger) // owns tdev from here on
	file, err := ipc.UAPIOpen(name)
	if err != nil {
		dev.Close()
		return nil, err
	}
	uapi, err := ipc.UAPIListen(name, file) // deletes the socket file when closed, so a new device can reopen it
	file.Close()
	if err != nil {
		dev.Close()
		return nil, err
	}
	go func() {
		for {
			c, err := uapi.Accept()
			if err != nil {
				return
			}
			go dev.IpcHandle(c)
		}
	}()
	return &userspaceDevice{dev: dev, uapi: uapi}, nil
}

func (u *userspaceDevice) Close() error {
	u.uapi.Close()
	u.dev.Close() // removes the tun interface
	return nil
}

func (t *linuxTunnel) closeDevice() {
	if t.device != nil {
		t.device.Close()
		t.device = nil
	}
}

// setRoutes keeps exactly these of the host's routes (have) in a table: tunnel ones dev <tunnel>, and others of type
// typ, without a device. In the main table it touches only the tunnel's.
func (t *linuxTunnel) setRoutes(link netlink.Link, have []netlink.Route, table int, tunnel, others []netip.Prefix,
	typ int) error {
	types := map[netip.Prefix]int{}
	for _, p := range tunnel {
		types[p] = unix.RTN_UNICAST
	}
	for _, p := range others {
		types[p] = typ
	}
	index, present, old := link.Attrs().Index, map[netip.Prefix]bool{}, []netlink.Route(nil)
	for _, r := range have {
		if r.Table != table || r.Dst == nil ||
			table == unix.RT_TABLE_MAIN && (r.LinkIndex != index || r.Protocol == unix.RTPROT_KERNEL) {
			continue
		}
		ip, _ := netip.AddrFromSlice(r.Dst.IP)
		ones, _ := r.Dst.Mask.Size()
		p := netip.PrefixFrom(ip, ones)
		if want, ok := types[p]; !ok {
			old = append(old, r)
		} else if r.Type == want && (want != unix.RTN_UNICAST || r.LinkIndex == index) {
			present[p] = true
		}
	}
	for _, p := range slices.Concat(tunnel, others) {
		if present[p] || p.Addr().Is6() && t.no6 {
			continue
		}
		present[p] = true
		r := netlink.Route{LinkIndex: index, Dst: ipNet(p), Table: table, Scope: unix.RT_SCOPE_LINK}
		if types[p] != unix.RTN_UNICAST {
			r = netlink.Route{Dst: ipNet(p), Table: table, Type: types[p]}
		}
		if err := netlink.RouteReplace(&r); err != nil {
			if p.Addr().Is6() {
				t.no6 = true
				slog.Warn("ip -6 route failed, IPv6 is not tunnelled", "route", p, "error", err)
				continue
			}
			return fmt.Errorf("ip route replace %s dev %s table %d: %w", p, link.Attrs().Name, table, err)
		}
	}
	for _, r := range old {
		_ = netlink.RouteDel(&r)
	}
	return nil
}

// resolvectlDns makes the tunnel's DNS servers the default for every lookup (~.), as wg-quick does with resolvconf.
func resolvectlDns(name string, dns []string) error {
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
		return nil
	}
	for _, args := range [][]string{append([]string{"dns", name}, servers...),
		append([]string{"domain", name}, domains...)} {
		if out, err := exec.Command("resolvectl", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("resolvectl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// Endpoint is the peer endpoint of the interface as WireGuard uses it now.
func (t *linuxTunnel) Endpoint() (netip.AddrPort, error) {
	wg, err := wgctrl.New()
	if err != nil {
		return netip.AddrPort{}, err
	}
	defer wg.Close()
	dev, err := wg.Device(t.name)
	if err != nil || len(dev.Peers) == 0 || dev.Peers[0].Endpoint == nil {
		return netip.AddrPort{}, err
	}
	ap := dev.Peers[0].Endpoint.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}

func (t *linuxTunnel) Traffic() (rx, tx uint64, err error) {
	wg, err := wgctrl.New()
	if err != nil {
		return 0, 0, err
	}
	defer wg.Close()
	dev, err := wg.Device(t.name)
	if err != nil {
		return 0, 0, err
	}
	if len(dev.Peers) == 0 {
		return 0, 0, errors.New("no peer")
	}
	return uint64(dev.Peers[0].ReceiveBytes), uint64(dev.Peers[0].TransmitBytes), nil
}

func (t *linuxTunnel) LocalPrefixes() []netip.Prefix {
	addrs, err := netlink.AddrList(nil, netlink.FAMILY_ALL)
	if err != nil {
		slog.Warn("ip addr list failed", "error", err)
		return nil
	}
	own, _ := netlink.LinkByName(t.name)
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
	// as wg-quick's suppress_prefixlength 0: other interfaces' routes in the main table keep winning, e.g. a
	// 10.96.1.0/24 dev wg1 whose own address is only a /32
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: unix.RT_TABLE_MAIN},
		netlink.RT_FILTER_TABLE)
	if err != nil {
		slog.Warn("ip route list failed", "error", err)
	}
	for _, r := range routes {
		if r.Dst == nil || (own != nil && r.LinkIndex == own.Attrs().Index) {
			continue
		}
		ip, ok := netip.AddrFromSlice(r.Dst.IP)
		if ones, _ := r.Dst.Mask.Size(); ok && ones > 0 {
			out = append(out, netip.PrefixFrom(ip.Unmap(), ones).Masked())
		}
	}
	return out
}

func (t *linuxTunnel) Remove() error {
	t.last = nil
	if t.device != nil {
		t.runHooks("PreDown", t.cfg.PreDown)
		t.closeDevice()
	} else {
		link, err := netlink.LinkByName(t.name)
		if err != nil {
			var notFound netlink.LinkNotFoundError
			if errors.As(err, &notFound) {
				return t.removeDirect()
			}
			return err
		}
		t.runHooks("PreDown", t.cfg.PreDown)
		if err := netlink.LinkDel(link); err != nil {
			return err
		}
	}
	err := t.removeDirect() // after the interface: PreDown still sees a complete tunnel
	t.runHooks("PostDown", t.cfg.PostDown)
	return err
}

func (t *linuxTunnel) removeDirect() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.clearDirect()
}
