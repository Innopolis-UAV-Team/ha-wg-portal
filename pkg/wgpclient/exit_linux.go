//go:build linux

package wgpclient

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

// Exit mode, see docs/design/jumpers.md: one wgpj<MeshIndex> per jumper, replies go back to the jumper the
// client's latest packet came through (connection mark n, table 0x5750 + n).
//
// Debugging: wg show; ip rule; ip route show table 0x5751; iptables -t mangle -S WGPC-PRE; iptables -S WGPC-FWD;
// iptables -t nat -S WGPC-NAT.

const (
	jumperLinkPrefix = "wgpj"
	markRulePref     = 5750
	markTableBase    = 0x5750
	maxMeshIndex     = 63
	exitPortBase     = 51900 // domain.ExitPortBase: wgx<slot> on the jumper listens on exitPortBase + slot
)

type ipFamily struct {
	nl   int
	ipt  string
	bits int
}

var ipFamilies = []ipFamily{{netlink.FAMILY_V4, "iptables", 32}, {netlink.FAMILY_V6, "ip6tables", 128}}

// chains: name, table, parent; each jumped first from its parent
var exitChains = [][3]string{
	{"WGPC-PRE", "mangle", "PREROUTING"},
	{"WGPC-OUT", "mangle", "OUTPUT"},
	{"WGPC-MSS", "mangle", "FORWARD"},
	{"WGPC-FWD", "filter", "FORWARD"},
	{"WGPC-NAT", "nat", "POSTROUTING"},
}

func jumperLinkIndex(name string) (int, bool) {
	rest, ok := strings.CutPrefix(name, jumperLinkPrefix)
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	return n, err == nil && n >= 1 && n <= maxMeshIndex
}

// applyExit makes the host an exit for every jumper in resp. It is idempotent.
func applyExit(cfg *Config, resp *clientapi.PollResponse) error {
	if resp.ExitPort == 0 {
		return errors.New("the coordinator has not allocated a slot for this exit yet")
	}
	var subnets []netip.Prefix
	for _, s := range resp.Subnets {
		if p, err := netip.ParsePrefix(s); err == nil {
			subnets = append(subnets, p.Masked())
		}
	}
	for _, kv := range [][2]string{{"net/ipv4/ip_forward", "1"}, {"net/ipv4/conf/all/rp_filter", "2"},
		{"net/ipv4/conf/default/rp_filter", "2"}, {"net/ipv6/conf/all/forwarding", "1"}} {
		if cur, err := os.ReadFile("/proc/sys/" + kv[0]); err == nil && strings.TrimSpace(string(cur)) == kv[1] {
			continue // already set, e.g. by Docker: /proc/sys is read-only in a container
		}
		if err := os.WriteFile("/proc/sys/"+kv[0], []byte(kv[1]), 0o644); err != nil {
			slog.Warn("sysctl failed", "key", kv[0], "error", err)
		}
	}

	wg, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("wgctrl: %w", err)
	}
	defer wg.Close()
	seen := map[linkKey]bool{}
	for _, j := range resp.Jumpers {
		if ip, err := netip.ParseAddr(j.Ip); err == nil {
			seen[linkKey{j.MeshIndex, ip, resp.ExitPort}] = true
		}
	}
	for key, l := range exitLinks { // jumpers that left, or whose address or exit port changed
		if !seen[key] {
			l.close()
			delete(exitLinks, key)
		}
	}
	want := map[int]bool{}
	for _, j := range resp.Jumpers {
		ip, err := netip.ParseAddr(j.Ip)
		if j.MeshIndex < 1 || j.MeshIndex > maxMeshIndex || err != nil {
			slog.Warn("skipping jumper without mesh index or address", "node", j.NodeId, "meshIndex", j.MeshIndex,
				"ip", j.Ip)
			continue
		}
		key := linkKey{j.MeshIndex, ip, resp.ExitPort}
		l, newPort, old := climb(key, j, resp, lastHandshake(wg, jumperLinkPrefix+strconv.Itoa(j.MeshIndex)))
		endpoint := netip.AddrPortFrom(ip, uint16(resp.ExitPort))
		if l.proc != nil {
			endpoint = l.local
		}
		err = ensureJumperLink(wg, cfg, resp.Mtu, j.MeshIndex, net.UDPAddrFromAddrPort(endpoint), subnets, newPort)
		if old != nil {
			old.Close() // after the endpoint moved: no packet of the tunnel goes to a closed socket
		}
		if err != nil {
			return fmt.Errorf("%s%d: %w", jumperLinkPrefix, j.MeshIndex, err)
		}
		want[j.MeshIndex] = true
	}
	if err := removeJumperLinks(want); err != nil {
		return err
	}
	if err := applyMarkRules(want); err != nil {
		return err
	}
	return applyExitChains(want, subnets)
}

// exitStale is how long a link may go without a handshake before it takes the next step; the jumper stops using an exit
// link after the same time (domain.ExitHandshakeFresh).
const exitStale = 180 * time.Second

// exitLink is the ladder state of one jumper link (docs/design/exit-transports.md): plain, plain on a new port, then
// TLS. Only applyExit and removeExit use it, on Run's goroutine.
type exitLink struct {
	step  int       // 1 plain, 2 plain on a new port, 3 and up: TLS if the jumper offers it, else again a new port
	since time.Time // when the step was taken
	proc  io.Closer // the TLS processor, nil on plain
	local netip.AddrPort
}

type linkKey struct {
	n    int
	ip   netip.Addr
	port int
}

var (
	exitLinks = map[linkKey]*exitLink{}
	clock     = time.Now // for the tests
	dialExit  = dialTransport
)

func (l *exitLink) close() {
	if l.proc != nil {
		l.proc.Close()
		l.proc = nil
	}
}

// climb returns the link's state for this apply: a stale link takes the next step, which always means a new listen
// port (a new flow on the path) and from step 3 a new TLS processor. old is the processor to close once the endpoint
// moved. A jumper the coordinator cannot reach starts over on plain: it may be down, not blocked.
func climb(key linkKey, j clientapi.Jumper, resp *clientapi.PollResponse, handshake time.Time) (l *exitLink,
	newPort bool, old io.Closer) {
	now := clock()
	l = exitLinks[key]
	if l == nil || !j.Healthy { // every unhealthy poll: once it is back, the link gets its full 180 s
		if l != nil {
			old = l.proc
		}
		l = &exitLink{step: 1, since: now}
		exitLinks[key] = l
		return l, false, old
	}
	if now.Sub(handshake) <= exitStale || now.Sub(l.since) <= exitStale {
		if l.proc == nil && l.step > 1 && handshake.After(l.since) {
			l.step = 1 // a new port worked: the next loss tries another one before TLS
		}
		return l, false, nil
	}
	l.step, l.since = l.step+1, now
	slog.Warn("exit link without handshake, next step", "interface", jumperLinkPrefix+strconv.Itoa(key.n),
		"jumper", j.NodeId, "step", l.step)
	if l.step < 3 {
		return l, true, nil
	}
	i := slices.IndexFunc(resp.Transports, func(t clientapi.Transport) bool { return t.Kind == clientapi.TransportTls })
	if i < 0 || j.TlsHost == "" {
		return l, true, nil
	}
	t := resp.Transports[i]
	t.Path += "/x" + strconv.Itoa(resp.ExitPort-exitPortBase) // the node's route to wgx<slot>
	local, proc, err := dialExit(t, netip.AddrPortFrom(key.ip, 0), j.TlsHost)
	if err != nil {
		slog.Warn("exit link: cannot start TLS", "jumper", j.NodeId, "error", err)
		return l, true, nil
	}
	old, l.proc, l.local = l.proc, proc, local
	return l, true, old
}

// lastHandshake of the link's peer; zero without one or without the link.
func lastHandshake(wg *wgctrl.Client, name string) time.Time {
	dev, err := wg.Device(name)
	if err != nil || len(dev.Peers) == 0 {
		return time.Time{}
	}
	return dev.Peers[0].LastHandshakeTime
}

func ensureJumperLink(wg *wgctrl.Client, cfg *Config, mtu, n int, endpoint *net.UDPAddr,
	subnets []netip.Prefix, newPort bool) error {
	name := jumperLinkPrefix + strconv.Itoa(n)
	link, err := netlink.LinkByName(name)
	if err != nil {
		attrs := netlink.NewLinkAttrs()
		attrs.Name = name
		if err := netlink.LinkAdd(&netlink.GenericLink{LinkAttrs: attrs, LinkType: "wireguard"}); err != nil {
			return fmt.Errorf("ip link add: %w", err)
		}
		if link, err = netlink.LinkByName(name); err != nil {
			return err
		}
		slog.Info("created jumper interface", "interface", name, "endpoint", endpoint)
	}
	if mtu > 0 && link.Attrs().MTU != mtu {
		if err := netlink.LinkSetMTU(link, mtu); err != nil {
			return fmt.Errorf("mtu %d: %w", mtu, err)
		}
	}
	for _, a := range cfg.Addresses { // the tunnel address as /32, so the main table gets no prefix route
		addr := &netlink.Addr{IPNet: &net.IPNet{IP: a.Addr().AsSlice(), Mask: net.CIDRMask(a.Addr().BitLen(),
			a.Addr().BitLen())}}
		if err := netlink.AddrReplace(link, addr); err != nil {
			return fmt.Errorf("ip addr replace %s: %w", addr, err)
		}
	}

	key, err := wgtypes.ParseKey(cfg.PrivateKey)
	if err != nil {
		return fmt.Errorf("private key: %w", err)
	}
	pub, err := wgtypes.ParseKey(cfg.PeerPublicKey)
	if err != nil {
		return fmt.Errorf("jumper public key: %w", err)
	}
	psk := wgtypes.Key{}
	if cfg.PeerPresharedKey != "" {
		if psk, err = wgtypes.ParseKey(cfg.PeerPresharedKey); err != nil {
			return fmt.Errorf("preshared key: %w", err)
		}
	}
	allowed := make([]net.IPNet, 0, len(subnets))
	for _, p := range subnets {
		allowed = append(allowed, net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())})
	}
	dev, err := wg.Device(name)
	if err != nil {
		return err
	}
	var peers []wgtypes.PeerConfig
	for _, p := range dev.Peers {
		if p.PublicKey != pub {
			peers = append(peers, wgtypes.PeerConfig{PublicKey: p.PublicKey, Remove: true})
		}
	}
	ka := keepalive
	peers = append(peers, wgtypes.PeerConfig{PublicKey: pub, PresharedKey: &psk, Endpoint: endpoint,
		PersistentKeepaliveInterval: &ka, ReplaceAllowedIPs: true, AllowedIPs: allowed})
	// never ReplacePeers: the running session survives
	conf := wgtypes.Config{PrivateKey: &key, Peers: peers}
	if newPort {
		zero := 0 // the kernel binds a free random port
		conf.ListenPort = &zero
	}
	if err := wg.ConfigureDevice(name, conf); err != nil {
		return err
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("ip link set up: %w", err)
	}

	// table 0x5750 + n holds only the VPN subnets dev wgpj<n>
	table := markTableBase + n
	keep := map[string]bool{}
	for _, dst := range allowed {
		r := netlink.Route{LinkIndex: link.Attrs().Index, Dst: &dst, Table: table, Scope: unix.RT_SCOPE_LINK}
		if err := netlink.RouteReplace(&r); err != nil {
			return fmt.Errorf("ip route replace %s table %d: %w", dst.String(), table, err)
		}
		keep[dst.String()] = true
	}
	for _, f := range ipFamilies {
		routes, err := netlink.RouteListFiltered(f.nl, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
		if err != nil {
			continue
		}
		for _, r := range routes {
			if r.Dst != nil && !keep[r.Dst.String()] {
				_ = netlink.RouteDel(&r)
			}
		}
	}
	return nil
}

func removeJumperLinks(keep map[int]bool) error {
	links, err := netlink.LinkList()
	if err != nil {
		return fmt.Errorf("ip link list: %w", err)
	}
	for _, l := range links {
		n, ok := jumperLinkIndex(l.Attrs().Name)
		if !ok || l.Type() != "wireguard" || keep[n] {
			continue
		}
		if err := netlink.LinkDel(l); err != nil {
			return fmt.Errorf("ip link del %s: %w", l.Attrs().Name, err)
		}
		slog.Info("removed jumper interface", "interface", l.Attrs().Name)
	}
	return nil
}

// applyMarkRules keeps "fwmark n/0xff lookup 0x5750+n" for the wanted n and removes the others.
func applyMarkRules(want map[int]bool) error {
	mask := uint32(0xff)
	for _, f := range ipFamilies {
		rules, err := netlink.RuleList(f.nl)
		if err != nil {
			if f.nl == netlink.FAMILY_V6 {
				continue // a host without IPv6
			}
			return fmt.Errorf("ip rule list: %w", err)
		}
		have := map[int]bool{}
		for _, r := range rules {
			n := r.Table - markTableBase
			if r.Priority != markRulePref || n < 1 || n > maxMeshIndex {
				continue
			}
			if want[n] && r.Mark == uint32(n) {
				have[n] = true
				continue
			}
			r.Family = f.nl
			if err := netlink.RuleDel(&r); err != nil {
				return fmt.Errorf("ip rule del %s: %w", r, err)
			}
		}
		for n := range want {
			if have[n] {
				continue
			}
			r := netlink.NewRule()
			r.Family, r.Priority, r.Table, r.Mark, r.Mask = f.nl, markRulePref, markTableBase+n, uint32(n), &mask
			if err := netlink.RuleAdd(r); err != nil && f.nl == netlink.FAMILY_V4 {
				return fmt.Errorf("ip rule add %s: %w", r, err)
			}
		}
	}
	return nil
}

// applyExitChains sets the WGPC-* chains. VPN sources are masqueraded out of every non-tunnel interface, so a
// multi-homed exit NATs whatever leaves through any uplink.
func applyExitChains(want map[int]bool, subnets []netip.Prefix) error {
	pre := [][]string{{"-j", "CONNMARK", "--restore-mark", "--mask", "0xff"}}
	for n := 1; n <= maxMeshIndex; n++ {
		if want[n] {
			pre = append(pre, []string{"-i", jumperLinkPrefix + strconv.Itoa(n), "-j", "CONNMARK", "--set-mark",
				fmt.Sprintf("%d/0xff", n)})
		}
	}
	wgpj := jumperLinkPrefix + "+"
	rules := map[string][][]string{
		"WGPC-PRE": pre,
		"WGPC-OUT": {{"-j", "CONNMARK", "--restore-mark", "--mask", "0xff"}},
		"WGPC-MSS": {{"-o", wgpj, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS",
			"--clamp-mss-to-pmtu"}},
		"WGPC-FWD": {{"-i", wgpj, "-j", "ACCEPT"}, {"-o", wgpj, "-j", "ACCEPT"}},
	}
	for _, f := range ipFamilies {
		rules["WGPC-NAT"] = nil
		for _, p := range subnets {
			if p.Addr().BitLen() == f.bits {
				rules["WGPC-NAT"] = append(rules["WGPC-NAT"],
					[]string{"-s", p.String(), "!", "-o", wgpj, "-j", "MASQUERADE"})
			}
		}
		for _, c := range exitChains {
			err := fillChain(f, c[1], c[2], c[0], rules[c[0]])
			if err != nil && f.nl == netlink.FAMILY_V6 {
				slog.Warn("ip6tables failed, IPv6 is not forwarded", "error", err)
				break
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// removeExit removes everything applyExit added; the sysctls stay.
func removeExit() error {
	for key, l := range exitLinks {
		l.close()
		delete(exitLinks, key)
	}
	for _, f := range ipFamilies {
		for _, c := range exitChains {
			for range 10 {
				if ipt(f, "-t", c[1], "-D", c[2], "-j", c[0]) != nil {
					break
				}
			}
			_ = ipt(f, "-t", c[1], "-F", c[0])
			_ = ipt(f, "-t", c[1], "-X", c[0])
		}
	}
	if err := applyMarkRules(nil); err != nil {
		return err
	}
	return removeJumperLinks(nil)
}

// fillChain creates the chain with exactly rules and keeps it jumped first from parent.
// shortcut: flush and re-add every poll leaves a sub-second window without rules; use iptables-restore if it matters
func fillChain(f ipFamily, table, parent, chain string, rules [][]string) error {
	_ = ipt(f, "-t", table, "-N", chain) // fails if it exists
	if err := ipt(f, "-t", table, "-F", chain); err != nil {
		return err
	}
	for _, r := range rules {
		if err := ipt(f, append([]string{"-t", table, "-A", chain}, r...)...); err != nil {
			return err
		}
	}
	listed, err := exec.Command(f.ipt, "-w", "-t", table, "-S", parent).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s -t %s -S %s: %w: %s", f.ipt, table, parent, err, strings.TrimSpace(string(listed)))
	}
	for _, line := range strings.Split(string(listed), "\n") {
		if strings.HasPrefix(line, "-A ") {
			if strings.TrimSpace(line) == "-A "+parent+" -j "+chain {
				return nil // already first
			}
			break
		}
	}
	for range 10 {
		if ipt(f, "-t", table, "-D", parent, "-j", chain) != nil {
			break
		}
	}
	return ipt(f, "-t", table, "-I", parent, "1", "-j", chain)
}

func ipt(f ipFamily, args ...string) error {
	args = append([]string{"-w"}, args...)
	if out, err := exec.Command(f.ipt, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %w: %s", f.ipt, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
