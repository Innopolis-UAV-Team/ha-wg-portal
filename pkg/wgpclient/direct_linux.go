//go:build linux && !android

package wgpclient

import (
	"bufio"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Direct rules on Linux, see docs/design/client-routing.md. While something is direct, the internet part of the allowed
// IPs moves from the main table to tables of the tunnel's own, which these ip rules ask before main:
//
//	32700 from all lookup T+2                      Direct.Keep: always into the tunnel
//	32701 from all fwmark T+1 lookup T+1           DNS of direct programs: into the tunnel,
//	32702 from all fwmark T+1 lookup main suppress_prefixlength 0    to the host's own networks,
//	32703 from all fwmark T+1 blackhole            or nowhere
//	32704 from all fwmark T lookup T+3             direct programs: drops what a socket bound to a device sends to Keep,
//	32705 from all fwmark T lookup main            the rest leaves beside the tunnel
//	32706 from <tunnel address> lookup T+1         open connections of the tunnel stay in it
//	32707 from 0.0.0.0 lookup T                    new connections: T+1's routes, and a throw route per direct prefix
//	32707 not from all iif lo lookup T             forwarded packets (containers, VMs)
//
// What is left is sent from one of the host's own addresses: open connections beside the tunnel, which stay there. IPv6
// has no rule for "no source address yet", so there the last two are "not from 2000::/3 iif lo lookup T". The config's
// own networks stay in main, where the longest prefix decides between them and the host's.
//
// Programs become direct in the cgroup <interface>.direct (JoinDirect), whose packets iptables marks and masquerades:
// they were routed before they are marked, so they may carry the tunnel's address.
//
// Debugging: ip rule; ip route show table <T>; iptables -t mangle -S <interface>-OUT; cat
// /sys/fs/cgroup/<interface>.direct/cgroup.procs.

const directRulePref = 32700 // right before main's 32766: the host's own rules keep winning

// SetDns sets the system's DNS servers for an interface. The container has no systemd-resolved and replaces it.
var SetDns = resolvectlDns

// directTable is the first of the tunnel's four tables, and the mark of its direct programs. Even, for the mask below.
func directTable(name string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(name))
	return 1_000_000 + 10*int(h.Sum32()%100_000)
}

func (t *linuxTunnel) ApplyDirect(d Direct) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	same := slices.Equal(d.Prefixes, t.direct.Prefixes) && slices.Equal(d.Keep, t.direct.Keep)
	t.direct = d
	link, err := netlink.LinkByName(t.name)
	if err != nil {
		if len(d.Prefixes) == 0 && !d.AppsAllowed {
			return nil // stopped; Remove cleans up
		}
		return err
	}
	return t.route(link, false, same)
}

func (t *linuxTunnel) FlushDns() { _ = exec.Command("resolvectl", "flush-caches").Run() }

// route brings routes, ip rules, DNS and the marks of direct programs in line with allowed and direct. Every step
// leaves a complete set of routes, so open connections survive a change in both directions. allowedChanged: also set the
// routes in main while nothing is direct; otherwise they are left alone, hooks may have changed them. check: look whether
// the iptables chains are still there. The caller holds mu.
func (t *linuxTunnel) route(link netlink.Link, allowedChanged, check bool) error {
	d, table := t.direct, directTable(t.name)
	dnsErr := t.setDns()
	rules, err := directRulesOf(table)
	if err != nil {
		return err
	}
	_, err = dump(func() ([]netlink.Rule, error) { return netlink.RuleList(netlink.FAMILY_V6) })
	rules6 := err == nil // without them, as on WSL, IPv6 stays in main: all of it goes into the tunnel
	var own, internet []netip.Prefix
	for _, p := range t.allowed {
		if slices.ContainsFunc(t.cfg.PeerAllowedIps, func(n netip.Prefix) bool {
			return n.Bits() > 0 && n.Bits() <= p.Bits() && n.Overlaps(p)
		}) || p.Addr().Is6() && !rules6 {
			own = append(own, p)
		} else {
			internet = append(internet, p)
		}
	}
	apps := d.AppsAllowed && directProgramsRun(t.name)
	active := len(d.Prefixes) > 0 || d.Dns.IsValid() || apps || len(rules) > 0 && t.directOpen(internet)
	active = active && len(internet) > 0
	if !active && len(rules) == 0 && !allowedChanged {
		return dnsErr
	}
	routes, err := dump(func() ([]netlink.Route, error) {
		return netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: unix.RT_TABLE_UNSPEC},
			netlink.RT_FILTER_TABLE)
	})
	if err != nil {
		return fmt.Errorf("ip route list: %w", err)
	}
	if !active {
		if err := t.setRoutes(link, routes, unix.RT_TABLE_MAIN, t.allowed, nil, 0); err != nil {
			return err
		}
		return errors.Join(dnsErr, t.clearDirect())
	}

	if t.chains && (!apps || check && ipt(ipFamilies[0], "-t", "mangle", "-C", "OUTPUT", "-j", t.name+"-OUT") != nil) {
		t.chains = false
	}
	if err := t.setRules(rules, internet, apps); err != nil {
		return err
	}
	if !apps && slices.ContainsFunc(rules, func(r netlink.Rule) bool { return r.Mark != 0 }) {
		t.removeChains()
	}
	keep := intersect(d.Keep, internet)
	for _, s := range []struct {
		table          int
		tunnel, others []netip.Prefix
		typ            int // of others
	}{{table + 2, keep, nil, 0}, {table + 3, nil, onlyIf(apps, keep), unix.RTN_BLACKHOLE}, {table + 1, internet, nil, 0},
		{table, internet, intersect(d.Prefixes, internet), unix.RTN_THROW}, {unix.RT_TABLE_MAIN, own, nil, 0}} {
		if err := t.setRoutes(link, routes, s.table, s.tunnel, s.others, s.typ); err != nil {
			return err
		}
	}
	if apps && !t.chains {
		if err := t.addChains(internet); err != nil {
			return errors.Join(dnsErr, fmt.Errorf("programs cannot be direct: %w", err))
		}
		t.chains = true
		if rules, err = directRulesOf(table); err != nil {
			return err
		}
		return errors.Join(dnsErr, t.setRules(rules, internet, apps)) // now JoinDirect's caller may start the program
	}
	return dnsErr
}

// setDns makes the forwarder the system's DNS server, or the config's servers without one.
func (t *linuxTunnel) setDns() error {
	dns := t.cfg.Dns
	if t.direct.Dns.IsValid() {
		dns = []string{t.direct.Dns.String()}
		for _, s := range t.cfg.Dns {
			if _, err := netip.ParseAddr(s); err != nil {
				dns = append(dns, s) // a search domain
			}
		}
	}
	if t.dns != nil && slices.Equal(dns, t.dns) {
		return nil
	}
	if err := SetDns(t.name, dns); err != nil {
		if t.direct.Dns.IsValid() {
			return fmt.Errorf("websites cannot be direct: %w", err)
		}
		slog.Warn("DNS is not set", "error", err)
	}
	t.dns = append([]string{}, dns...)
	return nil
}

func directRulesOf(table int) ([]netlink.Rule, error) {
	all, err := dump(func() ([]netlink.Rule, error) { return netlink.RuleList(netlink.FAMILY_ALL) })
	if err != nil {
		return nil, fmt.Errorf("ip rule list: %w", err)
	}
	return slices.DeleteFunc(all, func(r netlink.Rule) bool {
		return (r.Table < table || r.Table > table+3) && r.Mark != uint32(table) && r.Mark != uint32(table+1)
	}), nil
}

// setRules makes the ip rules of have, the tunnel's current ones, those of the list at the top. The rule for direct
// programs comes only once their packets are masqueraded.
func (t *linuxTunnel) setRules(have []netlink.Rule, internet []netip.Prefix, apps bool) error {
	table := directTable(t.name)
	key := func(r *netlink.Rule) string {
		return fmt.Sprint(r.Family, r.Priority, r.Table, r.Mark, r.Src, r.Invert, r.IifName)
	}
	want := map[string]bool{}
	for _, f := range ipFamilies {
		if !hasFamily(internet, f) {
			continue
		}
		var rules []*netlink.Rule
		add := func(pref, table int, mod func(r *netlink.Rule)) {
			r := netlink.NewRule()
			r.Family, r.Priority, r.Table = f.nl, directRulePref+pref, table
			mod(r)
			rules = append(rules, r)
		}
		add(0, table+2, func(*netlink.Rule) {})
		if apps {
			dns := uint32(table + 1)
			add(1, table+1, func(r *netlink.Rule) { r.Mark = dns })
			add(2, unix.RT_TABLE_MAIN, func(r *netlink.Rule) { r.Mark, r.SuppressPrefixlen = dns, 0 })
			add(3, 0, func(r *netlink.Rule) { r.Mark, r.Type = dns, unix.RTN_BLACKHOLE })
			add(4, table+3, func(r *netlink.Rule) { r.Mark = uint32(table) })
		}
		if apps && t.chains {
			add(5, unix.RT_TABLE_MAIN, func(r *netlink.Rule) { r.Mark = uint32(table) })
		}
		for _, a := range t.cfg.Addresses {
			if a.Addr().BitLen() == f.bits {
				add(6, table+1, func(r *netlink.Rule) { r.Src = ipNet(netip.PrefixFrom(a.Addr(), f.bits)) })
			}
		}
		if f.nl == netlink.FAMILY_V4 {
			add(7, table, func(r *netlink.Rule) { r.Src = ipNet(netip.PrefixFrom(netip.IPv4Unspecified(), 32)) })
			add(7, table, func(r *netlink.Rule) { r.Invert, r.IifName = true, "lo" })
		} else {
			// shortcut: an open direct connection from a private IPv6 address (NAT66) moves into the tunnel
			add(7, table, func(r *netlink.Rule) {
				r.Invert, r.IifName, r.Src = true, "lo", ipNet(netip.MustParsePrefix("2000::/3"))
			})
		}
		for _, r := range rules {
			want[key(r)] = true
			if slices.ContainsFunc(have, func(h netlink.Rule) bool { return key(&h) == key(r) }) {
				continue
			}
			if err := netlink.RuleAdd(r); err != nil && !errors.Is(err, unix.EEXIST) {
				return fmt.Errorf("ip rule add %s: %w", r, err)
			}
		}
	}
	for _, r := range have {
		if !want[key(&r)] {
			if err := netlink.RuleDel(&r); err != nil {
				return fmt.Errorf("ip rule del %s: %w", r, err)
			}
		}
	}
	return nil
}

// clearDirect removes everything of the direct rules but the routes in main; the ip rules last: they tell a killed
// process's leftovers.
func (t *linuxTunnel) clearDirect() error {
	table := directTable(t.name)
	rules, err := directRulesOf(table)
	if err != nil || len(rules) == 0 {
		return err
	}
	if slices.ContainsFunc(rules, func(r netlink.Rule) bool { return r.Mark != 0 }) {
		t.removeChains()
	}
	t.chains = false
	for n := table; n <= table+3; n++ {
		routes, err := dump(func() ([]netlink.Route, error) {
			return netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: n}, netlink.RT_FILTER_TABLE)
		})
		if err != nil {
			return fmt.Errorf("ip route list table %d: %w", n, err)
		}
		for _, r := range routes {
			_ = netlink.RouteDel(&r)
		}
	}
	return t.setRules(rules, nil, false)
}

// directOpen: a connection beside the tunnel to an address that would move into it is still open.
func (t *linuxTunnel) directOpen(internet []netip.Prefix) bool {
	for _, list := range []func(uint8) ([]*netlink.Socket, error){netlink.SocketDiagTCP, netlink.SocketDiagUDP} {
		for _, f := range ipFamilies {
			sockets, err := list(uint8(f.nl))
			if err != nil {
				slog.Debug("cannot list the open connections", "error", err)
			}
			for _, s := range sockets {
				src, _ := netip.AddrFromSlice(s.ID.Source)
				dst, _ := netip.AddrFromSlice(s.ID.Destination)
				src, dst = src.Unmap(), dst.Unmap()
				if s.State != netlink.TCP_TIME_WAIT && dst.IsValid() && !dst.IsUnspecified() &&
					!slices.ContainsFunc(t.cfg.Addresses, func(p netip.Prefix) bool { return p.Addr() == src }) &&
					slices.ContainsFunc(internet, func(p netip.Prefix) bool { return p.Contains(dst) }) {
					return true
				}
			}
		}
	}
	return false
}

// directCgroup is the directory of the direct programs' cgroup.
func directCgroup(name string) (string, error) {
	f, err := os.Open("/proc/self/mounts")
	if err != nil {
		return "", err
	}
	defer f.Close()
	for sc := bufio.NewScanner(f); sc.Scan(); {
		if m := strings.Fields(sc.Text()); len(m) > 2 && m[2] == "cgroup2" {
			return filepath.Join(m[1], name+".direct"), nil
		}
	}
	return "", errors.New("this system has no cgroup v2")
}

// directProgramsRun looks for programs in the cgroup by removing it, which works only without any.
func directProgramsRun(name string) bool {
	dir, err := directCgroup(name)
	return err == nil && errors.Is(os.Remove(dir), unix.EBUSY)
}

// JoinDirect moves this process into the group of programs whose traffic leaves beside the tunnel of the interface.
// The programs it starts belong to it too. Wait for DirectReady before starting one.
func JoinDirect(iface string) error {
	dir, err := directCgroup(iface)
	if err != nil {
		return err
	}
	for range 10 {
		if err = os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		// the service may remove the empty group in between
		if err = os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte("0"), 0); err == nil {
			return nil
		}
	}
	return err
}

// DirectReady reports whether the tunnel of the interface routes direct programs.
// shortcut: right after the last direct program ended it may still say yes, for as long as the service takes to clean
// up; a program started then uses the tunnel for up to healthInterval
func DirectReady(iface string) bool {
	table := directTable(iface)
	rules, err := directRulesOf(table)
	return err == nil && slices.ContainsFunc(rules, func(r netlink.Rule) bool {
		return r.Mark == uint32(table) && r.Table == unix.RT_TABLE_MAIN
	})
}

// directChains: suffix of the name, table, parent; as exitChains.
var directChains = [][3]string{{"-OUT", "mangle", "OUTPUT"}, {"-PRE", "mangle", "PREROUTING"}, {"-NAT", "nat", "POSTROUTING"}}

// addChains marks the packets of direct programs and masquerades them.
func (t *linuxTunnel) addChains(internet []netip.Prefix) error {
	mark, dnsMark := strconv.Itoa(directTable(t.name)), strconv.Itoa(directTable(t.name)+1)
	both := mark + "/0xfffffffe"
	rules := [][][]string{
		{{"-m", "cgroup", "!", "--path", t.name + ".direct", "-j", "RETURN"},
			{"-o", "lo", "-j", "RETURN"},
			{"-j", "MARK", "--set-mark", mark},
			{"-p", "udp", "--dport", "53", "-j", "MARK", "--set-mark", dnsMark},
			{"-p", "tcp", "--dport", "53", "-j", "MARK", "--set-mark", dnsMark},
			{"-j", "CONNMARK", "--save-mark"}},
		{{"-m", "connmark", "--mark", both, "-j", "CONNMARK", "--restore-mark"}},
		{{"-m", "mark", "--mark", both, "-j", "MASQUERADE"}},
	}
	// with rp_filter=1 the answers must be checked with their mark; it stays on, as with wg-quick, which needs it too
	const key = "/proc/sys/net/ipv4/conf/all/src_valid_mark"
	if cur, err := os.ReadFile(key); err != nil || strings.TrimSpace(string(cur)) != "1" {
		if err := os.WriteFile(key, []byte("1"), 0o644); err != nil {
			slog.Warn("sysctl failed", "key", key, "error", err)
		}
	}
	for _, f := range ipFamilies {
		if !hasFamily(internet, f) {
			continue
		}
		for i, c := range directChains {
			if err := fillChain(f, c[1], c[2], t.name+c[0], rules[i]); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *linuxTunnel) removeChains() {
	for _, f := range ipFamilies {
		for _, c := range directChains {
			for ipt(f, "-t", c[1], "-D", c[2], "-j", t.name+c[0]) == nil {
			}
			_ = ipt(f, "-t", c[1], "-F", t.name+c[0])
			_ = ipt(f, "-t", c[1], "-X", t.name+c[0])
		}
	}
}

func onlyIf(cond bool, ps []netip.Prefix) []netip.Prefix {
	if cond {
		return ps
	}
	return nil
}

// intersect returns the parts of ps inside xs.
func intersect(ps, xs []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range ps {
		for _, x := range xs {
			if !p.Overlaps(x) {
				continue
			}
			if p.Bits() < x.Bits() {
				out = append(out, x)
			} else {
				out = append(out, p.Masked())
			}
		}
	}
	return out
}

func hasFamily(ps []netip.Prefix, f ipFamily) bool {
	return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Addr().BitLen() == f.bits })
}

func ipNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// dump repeats a netlink dump that something changed under.
func dump[T any](list func() ([]T, error)) (out []T, err error) {
	for range 5 {
		if out, err = list(); !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
	}
	return out, err
}
