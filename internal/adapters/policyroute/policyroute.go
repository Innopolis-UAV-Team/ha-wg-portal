// Package policyroute applies the routing policy (exits, bypass and blackhole lists) to the Linux kernel:
// ipsets via netlink, iptables chains via the iptables/ip6tables binaries, ip rules, the overlay and exit tables
// via netlink, the wgx exit and wgm mesh interfaces via netlink and wgctrl. See docs/design/jumpers.md.
//
// Debugging on a node: ip rule; ip route show table <0x57000000 + link index> (0x57000000 = 1459617792: overlay,
// 0x57000001: unreachable); wg show; ipset list -t; iptables -S WGP-FWD; iptables -t mangle -S WGP-MARK;
// iptables -S WGP-ACL; iptables -t mangle -S WGP-MSS; iptables -t nat -S WGP-NAT (and the ip6tables equivalents).
package policyroute

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/h44z/wg-portal/internal/awg"
	"github.com/h44z/wg-portal/internal/config"
	"github.com/h44z/wg-portal/internal/domain"
)

const (
	chainForward = "WGP-FWD"  // filter table, jumped from FORWARD position 1
	chainAcl     = "WGP-ACL"  // filter table, jumped from WGP-FWD position 1, only with realms
	chainMark    = "WGP-MARK" // mangle table, jumped from PREROUTING position 1
	chainNat     = "WGP-NAT"  // nat table, jumped from POSTROUTING position 1, only with the overlay
	chainMss     = "WGP-MSS"  // mangle table, jumped from FORWARD position 1, only with the overlay
	setVpn       = "wgp-vpn"  // all networks in the VPN, only with realms
	setRealm     = "wgp-r-"   // + realm id: its networks
	setMaxElem   = 1 << 20
	dnsTimeout   = 3600 // default timeout of DNS sets, entries always carry their own
)

var markMask = fmt.Sprintf("0x%x/0x%x", domain.PolicyBypassMark, domain.PolicyBypassMark)

type family struct {
	nl       int    // netlink family
	ipt      string // iptables binary
	suffix   string // set name suffix
	icmpDeny string
	bits     int
}

var families = []family{
	{netlink.FAMILY_V4, "iptables", "4", "icmp-admin-prohibited", 32},
	{netlink.FAMILY_V6, "ip6tables", "6", "icmp6-adm-prohibited", 128},
}

// set names: wgp-block4, wgp-block-dns6, wgp-bypass4, ...
func setName(kind domain.RoutingListKind, dns bool, f family) string {
	name := "wgp-bypass"
	if kind == domain.RoutingListBlackhole {
		name = "wgp-block"
	}
	if dns {
		name += "-dns"
	}
	return name + f.suffix
}

type Controller struct {
	cfg *config.Config

	mu         sync.Mutex
	staticHash [32]byte // static set content applied by this process
	// translators of the disguised mesh links. They live in this process, so those links pause while it restarts.
	meshAwg map[meshAwgLink]*awg.Client
}

func NewController(cfg *config.Config) *Controller {
	return &Controller{cfg: cfg, meshAwg: map[meshAwgLink]*awg.Client{}}
}

// region apply

func (c *Controller) Apply(ctx context.Context, spec domain.PolicySpec) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !spec.Enabled() {
		c.cleanup(ctx)
		return nil
	}
	links := map[string]netlink.Link{}
	for _, pi := range spec.Interfaces {
		link, err := netlink.LinkByName(pi.Name)
		if err != nil {
			slog.Debug("policyroute: interface not present yet, skipping its exits", "interface", pi.Name)
			continue
		}
		links[pi.Name] = link
	}
	exitLinks, err := c.applyExitLinks(spec, links)
	if err != nil {
		return err
	}
	meshLinks, err := c.applyMeshLinks(spec, links)
	if err != nil {
		return err
	}
	for _, pi := range spec.Interfaces {
		for _, e := range pi.Exits {
			link, ok := exitLinks[e.Slot]
			if !ok {
				continue
			}
			table := domain.ExitRoutingTable(link.Attrs().Index)
			if table == pi.Table || table == c.cfg.Advanced.RouteTableOffset+link.Attrs().Index {
				return fmt.Errorf("exit table %d of %s collides with the routing table of %s, change "+
					"advanced.route_table_offset or the interface routing table", table, link.Attrs().Name, pi.Name)
			}
		}
	}

	if err := c.applySets(spec); err != nil {
		return err
	}
	for _, f := range families {
		err := c.applyChains(ctx, f, spec)
		if err != nil && f.nl == netlink.FAMILY_V6 {
			slog.Warn("policyroute: IPv6 firewall rules failed, IPv6 is not filtered", "error", err)
			continue
		}
		if err != nil {
			return err
		}
	}
	if err := c.applyRules(spec, links, exitLinks); err != nil {
		return err
	}
	c.removeRealmSets(spec) // after the chains that used them
	return c.applyRoutes(spec, links, exitLinks, meshLinks)
}

func (c *Controller) applySets(spec domain.PolicySpec) error {
	h := sha256.New()
	_, _ = fmt.Fprint(h, spec.Block, spec.Bypass)
	var hash [32]byte
	copy(hash[:], h.Sum(nil))

	dnsTo := uint32(dnsTimeout)
	for _, f := range families {
		for _, kind := range []domain.RoutingListKind{domain.RoutingListBlackhole, domain.RoutingListBypass} {
			name := setName(kind, true, f)
			if err := createSet(name, f, &dnsTo, false); err != nil {
				return err
			}
			if slices.Contains(spec.FlushDns, kind) {
				if err := netlink.IpsetFlush(name); err != nil {
					return fmt.Errorf("ipset flush %s: %w", name, err)
				}
				slog.Debug("policyroute: flushed dns set", "set", name)
			}
			static := spec.Bypass
			if kind == domain.RoutingListBlackhole {
				static = spec.Block
			}
			if hash != c.staticHash || !setExists(setName(kind, false, f)) {
				if err := rebuildSet(setName(kind, false, f), f, static); err != nil {
					return err
				}
			}
		}
	}
	c.staticHash = hash
	if len(spec.Realms) == 0 {
		return nil
	}
	f := families[0]
	for _, r := range spec.Realms {
		if err := rebuildSet(realmSet(r, f), f, r.Networks); err != nil {
			return err
		}
	}
	return rebuildSet(setVpn+f.suffix, f, spec.VpnNetworks)
}

func realmSet(r domain.PolicyRealm, f family) string { return setRealm + r.Id + f.suffix }

// removeRealmSets destroys the sets of realms that are not in spec.
func (c *Controller) removeRealmSets(spec domain.PolicySpec) {
	keep := map[string]bool{setVpn + families[0].suffix: len(spec.Realms) > 0}
	for _, r := range spec.Realms {
		keep[realmSet(r, families[0])] = true
	}
	sets, err := netlink.IpsetListAll()
	if err != nil {
		slog.Debug("policyroute: listing sets failed", "error", err)
		return
	}
	for _, s := range sets {
		if (strings.HasPrefix(s.SetName, setRealm) || strings.HasPrefix(s.SetName, setVpn)) && !keep[s.SetName] {
			if err := netlink.IpsetDestroy(s.SetName); err != nil {
				slog.Debug("policyroute: set not removed", "set", s.SetName, "error", err)
			}
		}
	}
}

func setExists(name string) bool {
	_, err := netlink.IpsetList(name)
	return err == nil
}

func createSet(name string, f family, timeout *uint32, exclusive bool) error {
	err := netlink.IpsetCreate(name, "hash:net", netlink.IpsetCreateOptions{
		Replace: !exclusive, Family: uint8(f.nl), MaxElements: setMaxElem, Timeout: timeout,
	})
	if err != nil {
		return fmt.Errorf("ipset create %s: %w", name, err)
	}
	return nil
}

// rebuildSet fills a temporary set and swaps it in, so the live set is never empty in between.
func rebuildSet(name string, f family, prefixes []netip.Prefix) error {
	tmp := name + "-tmp"
	_ = netlink.IpsetDestroy(tmp)
	if err := createSet(tmp, f, nil, true); err != nil {
		return err
	}
	defer func() { _ = netlink.IpsetDestroy(tmp) }()
	n := 0
	for _, p := range prefixes {
		if p.Addr().BitLen() != f.bits {
			continue
		}
		err := netlink.IpsetAdd(tmp, &netlink.IPSetEntry{IP: p.Addr().AsSlice(), CIDR: uint8(p.Bits())})
		if err != nil {
			return fmt.Errorf("ipset add %s %s: %w", tmp, p, err)
		}
		n++
	}
	if err := createSet(name, f, nil, false); err != nil {
		return err
	}
	if err := netlink.IpsetSwap(name, tmp); err != nil {
		return fmt.Errorf("ipset swap %s %s: %w", name, tmp, err)
	}
	slog.Debug("policyroute: rebuilt set", "set", name, "entries", n)
	return nil
}

// AddDnsEntry adds an address learned by the DNS forwarder; timeout is the clamped record TTL.
func (c *Controller) AddDnsEntry(kind domain.RoutingListKind, addr netip.Addr, timeout uint32) error {
	f := families[0]
	if addr.Is6() && !addr.Is4In6() {
		f = families[1]
	}
	addr = addr.Unmap()
	name := setName(kind, true, f)
	err := netlink.IpsetAdd(name, &netlink.IPSetEntry{
		IP: addr.AsSlice(), CIDR: uint8(f.bits), Timeout: &timeout, Replace: true,
	})
	if err != nil {
		return fmt.Errorf("ipset add %s %s timeout %d: %w", name, addr, timeout, err)
	}
	slog.Debug("policyroute: dns entry", "set", name, "addr", addr, "timeout", timeout)
	return nil
}

func (c *Controller) applyChains(ctx context.Context, f family, spec domain.PolicySpec) error {
	fwd, acl, mark := chainRules(spec, f)
	// one transaction, so realms and blackhole lists never have a moment without rules
	if err := c.restore(ctx, f, "filter", []chain{{chainForward, fwd}, {chainAcl, acl}}); err != nil {
		return err
	}
	if err := c.restore(ctx, f, "mangle", []chain{{chainMark, mark}}); err != nil {
		return err
	}
	if err := c.ensureJump(ctx, f, "filter", "FORWARD", chainForward); err != nil {
		return err
	}
	if err := c.ensureJump(ctx, f, "mangle", "PREROUTING", chainMark); err != nil {
		return err
	}
	if nat := natRules(spec, f); len(nat) == 0 {
		c.removeChain(ctx, f, "nat", "POSTROUTING", chainNat)
	} else if err := c.fillChain(ctx, f, "nat", "POSTROUTING", chainNat, nat...); err != nil {
		return err
	}
	if !spec.HasOverlay() {
		c.removeChain(ctx, f, "mangle", "FORWARD", chainMss)
		return nil
	}
	return c.fillChain(ctx, f, "mangle", "FORWARD", chainMss,
		[]string{"-o", "wg+", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"})
}

type chain struct {
	name  string
	rules [][]string
}

// chainRules returns the rules of WGP-FWD, WGP-ACL and WGP-MARK.
func chainRules(spec domain.PolicySpec, f family) (fwd, acl, mark [][]string) {
	if acl = aclRules(spec, f); len(acl) > 0 {
		fwd = append(fwd, []string{"-j", chainAcl}) // before every ACCEPT, those for exits and the mesh included
	}
	fwd = append(fwd, antiSpoofRules(spec, f)...)
	for _, pi := range spec.Interfaces {
		for _, dns := range []bool{false, true} {
			block := []string{"-i", pi.Name, "-m", "set", "--match-set", setName(domain.RoutingListBlackhole, dns, f), "dst"}
			fwd = append(fwd, rejectRules(f, block...)...)
			mark = append(mark, []string{"-i", pi.Name, "-m", "set", "--match-set",
				setName(domain.RoutingListBypass, dns, f), "dst", "-j", "MARK", "--set-xmark", markMask})
		}
	}
	if spec.HasOverlay() { // after the blackhole REJECTs; never X->X, X->Y or wgm->wgm (no multi-hop)
		wgx, wgm := exitLinkPrefix+"+", meshLinkPrefix+"+"
		for _, pi := range spec.Interfaces {
			for _, io := range [][2]string{{pi.Name, wgx}, {wgx, pi.Name}, {pi.Name, wgm}, {wgm, pi.Name}} {
				fwd = append(fwd, []string{"-i", io[0], "-o", io[1], "-j", "ACCEPT"})
			}
		}
		// an exit answers over the jumper it heard the client on, until the client sends on that connection again
		fwd = append(fwd, []string{"-i", wgx, "-o", wgm, "-j", "ACCEPT"})
	}
	return fwd, acl, mark
}

// rejectRules reject what matches at once: TCP with a reset, anything else with an ICMP error.
func rejectRules(f family, match ...string) [][]string {
	return [][]string{
		slices.Concat(match, []string{"-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"}),
		slices.Concat(match, []string{"-j", "REJECT", "--reject-with", f.icmpDeny}),
	}
}

// aclRules isolate the realms from each other and from the main one. The chain only rejects or returns: what passes
// goes on through WGP-FWD. Every realm reaches the tunnel addresses of the exits, clients ping them to pick an exit.
func aclRules(spec domain.PolicySpec, f family) [][]string {
	if len(spec.Realms) == 0 || f.nl != netlink.FAMILY_V4 {
		return nil
	}
	rules := [][]string{{"-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "RETURN"}}
	for _, pi := range spec.Interfaces {
		for _, e := range pi.Exits {
			for _, ip := range e.TunnelIps {
				if ip.Is4() {
					rules = append(rules, []string{"-d", ip.String() + "/32", "-j", "RETURN"})
				}
			}
		}
	}
	match := func(set, dir string) []string { return []string{"-m", "set", "--match-set", set, dir} }
	vpn := setVpn + f.suffix
	for _, r := range spec.Realms {
		realm := realmSet(r, f)
		rules = append(rules, slices.Concat(match(realm, "src"), match(realm, "dst"), []string{"-j", "RETURN"}))
		rules = append(rules, rejectRules(f, slices.Concat(match(realm, "src"), match(vpn, "dst"))...)...)
		rules = append(rules, rejectRules(f, slices.Concat(match(vpn, "src"), match(realm, "dst"))...)...)
	}
	return rules
}

func natRules(spec domain.PolicySpec, f family) [][]string {
	var nat [][]string
	if spec.HasOverlay() {
		// traffic into exits and the mesh is never NATed, whatever the PostUp hook does
		nat = append(nat, []string{"-o", exitLinkPrefix + "+", "-j", "ACCEPT"},
			[]string{"-o", meshLinkPrefix + "+", "-j", "ACCEPT"})
		if f.nl == netlink.FAMILY_V4 { // another jumper's own traffic leaves with this jumper's interface address
			nat = append(nat, []string{"-s", domain.MeshSourceNet, "-j", "MASQUERADE"})
		}
	}
	if f.nl == netlink.FAMILY_V4 && len(spec.Masquerade) > 0 {
		for _, pi := range spec.Interfaces {
			nat = append(nat, []string{"-o", pi.Name, "-j", "RETURN"}) // peers see each other's addresses
		}
		for _, p := range spec.Masquerade {
			nat = append(nat, []string{"-s", p.String(), "-j", "MASQUERADE"})
		}
	}
	return nat
}

// restore replaces the rules of the chains in one transaction, creating them if needed. Other chains stay.
func (c *Controller) restore(ctx context.Context, f family, table string, chains []chain) error {
	var in strings.Builder
	in.WriteString("*" + table + "\n")
	for _, ch := range chains {
		in.WriteString(":" + ch.name + " - [0:0]\n")
	}
	for _, ch := range chains {
		for _, r := range ch.rules {
			in.WriteString("-A " + ch.name + " " + strings.Join(r, " ") + "\n")
		}
	}
	in.WriteString("COMMIT\n")
	cmd := exec.CommandContext(ctx, f.ipt+"-restore", "-w", "--noflush")
	cmd.Stdin = strings.NewReader(in.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s-restore of %s: %w: %s", f.ipt, table, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// fillChain creates the chain with exactly the given rules and keeps it jumped first from parent.
func (c *Controller) fillChain(ctx context.Context, f family, table, parent, chain string, rules ...[]string) error {
	_ = c.ipt(ctx, f, "-t", table, "-N", chain) // fails if it exists
	if err := c.ipt(ctx, f, "-t", table, "-F", chain); err != nil {
		return err
	}
	for _, r := range rules {
		if err := c.ipt(ctx, f, append([]string{"-t", table, "-A", chain}, r...)...); err != nil {
			return err
		}
	}
	return c.ensureJump(ctx, f, table, parent, chain)
}

// removeChain removes the jumps to chain and the chain; errors only mean it is not there.
func (c *Controller) removeChain(ctx context.Context, f family, table, parent, chain string) {
	for range 10 {
		if c.ipt(ctx, f, "-t", table, "-D", parent, "-j", chain) != nil {
			break
		}
	}
	_ = c.ipt(ctx, f, "-t", table, "-F", chain)
	_ = c.ipt(ctx, f, "-t", table, "-X", chain)
}

// antiSpoofRules keep an exit from sending with a client's source: a wgx peer accepts any source. Its own tunnel IP
// may reach the server interfaces, any other VPN source is dropped. Two rules instead of "-s subnet ! -s ip",
// which iptables cannot express without an extra match module.
func antiSpoofRules(spec domain.PolicySpec, f family) [][]string {
	var subnets []string
	for _, pi := range spec.Interfaces {
		for _, a := range pi.Addresses {
			if a.Addr().BitLen() == f.bits {
				subnets = append(subnets, a.Masked().String())
			}
		}
	}
	var rules [][]string
	for _, pi := range spec.Interfaces {
		for _, e := range pi.Exits {
			name := exitLinkName(e.Slot)
			for _, ip := range e.TunnelIps {
				if ip.BitLen() != f.bits {
					continue
				}
				for _, x := range spec.Interfaces {
					rules = append(rules, []string{"-i", name, "-s", netip.PrefixFrom(ip, f.bits).String(), "-o", x.Name,
						"-j", "ACCEPT"})
				}
			}
			for _, s := range subnets {
				rules = append(rules, []string{"-i", name, "-s", s, "-j", "DROP"})
			}
		}
	}
	return rules
}

// ensureJump keeps "-j target" as the first rule of chain, also when a PostUp hook inserted rules before it.
func (c *Controller) ensureJump(ctx context.Context, f family, table, chain, target string) error {
	if first, err := c.firstRule(ctx, f, table, chain); err == nil && first == "-A "+chain+" -j "+target {
		return nil
	}
	for range 10 {
		if c.ipt(ctx, f, "-t", table, "-D", chain, "-j", target) != nil {
			break
		}
	}
	return c.ipt(ctx, f, "-t", table, "-I", chain, "1", "-j", target)
}

func (c *Controller) firstRule(ctx context.Context, f family, table, chain string) (string, error) {
	out, err := exec.CommandContext(ctx, f.ipt, "-w", "-t", table, "-S", chain).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s -t %s -S %s: %w: %s", f.ipt, table, chain, err, strings.TrimSpace(string(out)))
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "-A ") {
			return strings.TrimSpace(line), nil
		}
	}
	return "", nil
}

type ruleKey struct {
	family int
	pref   int
	iif    string
	src    string
	table  int
	mark   uint32
}

func keyOf(r netlink.Rule, fam int) ruleKey {
	src := ""
	if r.Src != nil {
		src = r.Src.String()
	}
	return ruleKey{family: fam, pref: r.Priority, iif: r.IifName, src: src, table: r.Table, mark: r.Mark}
}

// isOurRule matches the shape of the rules desiredRules builds, so foreign rules at our priorities survive.
func isOurRule(r netlink.Rule) bool {
	switch r.Priority {
	case domain.RulePrefOverlay:
		return r.IifName == "" && r.Table == domain.OverlayRoutingTable
	case domain.RulePrefClientExit:
		return r.IifName != "" && r.Src != nil && (r.Table == unix.RT_TABLE_MAIN || domain.IsExitRoutingTable(r.Table))
	case domain.RulePrefBypass:
		return r.IifName != "" && r.Table == unix.RT_TABLE_MAIN && r.Mark == domain.PolicyBypassMark
	case domain.RulePrefProbe:
		return r.IifName != "" && r.Table == unix.RT_TABLE_MAIN && r.Src != nil
	case domain.RulePrefExit: // main: the interface has no default exit
		return r.IifName != "" && (r.Table == unix.RT_TABLE_MAIN || domain.IsExitRoutingTable(r.Table))
	}
	return false
}

func hostNet(a netip.Addr) *net.IPNet {
	return &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(a.BitLen(), a.BitLen())}
}

func familyOf(a netip.Addr) int {
	if a.Is4() {
		return netlink.FAMILY_V4
	}
	return netlink.FAMILY_V6
}

// exitTable maps an exit target (a slot or domain.ExitTarget*) to its table; a missing wgx fails closed.
func exitTable(target int, exitLinks map[int]netlink.Link) int {
	if target == domain.ExitTargetMain {
		return unix.RT_TABLE_MAIN
	}
	if link, ok := exitLinks[target]; ok {
		return domain.ExitRoutingTable(link.Attrs().Index)
	}
	return domain.UnreachableRoutingTable
}

func (c *Controller) desiredRules(spec domain.PolicySpec, links map[string]netlink.Link,
	exitLinks map[int]netlink.Link) []netlink.Rule {
	var rules []netlink.Rule
	mask := uint32(domain.PolicyBypassMark)
	if spec.HasOverlay() {
		for _, f := range families {
			r := netlink.NewRule()
			r.Family, r.Priority, r.Table = f.nl, domain.RulePrefOverlay, domain.OverlayRoutingTable
			rules = append(rules, *r)
		}
	}
	for _, pi := range spec.Interfaces {
		for _, f := range families {
			r := netlink.NewRule()
			r.Family, r.Priority, r.IifName, r.Table = f.nl, domain.RulePrefBypass, pi.Name, unix.RT_TABLE_MAIN
			r.Mark, r.Mask = domain.PolicyBypassMark, &mask
			rules = append(rules, *r)
		}
		for _, src := range pi.ProbeSources {
			r := netlink.NewRule()
			r.Family, r.Priority, r.IifName, r.Table = familyOf(src), domain.RulePrefProbe, pi.Name, unix.RT_TABLE_MAIN
			r.Src = hostNet(src)
			rules = append(rules, *r)
		}
		if _, ok := links[pi.Name]; !ok || len(pi.Exits) == 0 {
			continue
		}
		for _, ce := range pi.ClientExits {
			r := netlink.NewRule()
			r.Family, r.Priority, r.IifName = familyOf(ce.Source), domain.RulePrefClientExit, pi.Name
			r.Src, r.Table = hostNet(ce.Source), exitTable(ce.Exit, exitLinks)
			rules = append(rules, *r)
		}
		for _, f := range families {
			if f.nl == netlink.FAMILY_V6 && !pi.V6 {
				continue
			}
			r := netlink.NewRule()
			r.Family, r.Priority, r.IifName = f.nl, domain.RulePrefExit, pi.Name
			r.Table = exitTable(pi.DefaultExit, exitLinks)
			rules = append(rules, *r)
		}
	}
	return rules
}

// applyRules adds missing and removes stale rules of our priorities.
func (c *Controller) applyRules(spec domain.PolicySpec, links map[string]netlink.Link,
	exitLinks map[int]netlink.Link) error {
	want := map[ruleKey]netlink.Rule{}
	for _, r := range c.desiredRules(spec, links, exitLinks) {
		want[keyOf(r, r.Family)] = r
	}
	for _, f := range families {
		existing, err := netlink.RuleList(f.nl)
		if ipv6Unavailable(f, err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("ip rule list: %w", err)
		}
		for _, r := range existing {
			if !isOurRule(r) {
				continue
			}
			k := keyOf(r, f.nl)
			if _, ok := want[k]; ok {
				delete(want, k) // already present
				continue
			}
			r.Family = f.nl // RuleList does not populate it
			if err := netlink.RuleDel(&r); err != nil {
				return fmt.Errorf("ip rule del %s: %w", r, err)
			}
			slog.Debug("policyroute: removed rule", "rule", r.String())
		}
	}
	for _, r := range want {
		if err := netlink.RuleAdd(&r); err != nil && !ipv6Unavailable(families[1], err, r.Family) {
			return fmt.Errorf("ip rule add %s: %w", r.String(), err)
		}
		slog.Debug("policyroute: added rule", "rule", r.String())
	}
	return nil
}

func defaultDst(f family) *net.IPNet {
	return &net.IPNet{IP: make(net.IP, f.bits/8), Mask: net.CIDRMask(0, f.bits)}
}

func routeKey(r netlink.Route, fam int) string {
	dst := "default" // listed default routes may come without Dst
	if r.Dst != nil {
		if ones, _ := r.Dst.Mask.Size(); ones > 0 {
			dst = r.Dst.String()
		}
	}
	link := r.LinkIndex
	if r.Type == unix.RTN_UNREACHABLE {
		link = 0 // IPv6 reports these on lo
	}
	return fmt.Sprintf("%d|%d|%s|%d|%d", fam, r.Table, dst, link, r.Type)
}

// applyRoutes sets the overlay table, the unreachable table and "default dev wgx<slot>" in each exit table, and
// removes every other route in the exit table range.
func (c *Controller) applyRoutes(spec domain.PolicySpec, links map[string]netlink.Link,
	exitLinks, meshLinks map[int]netlink.Link) error {
	return applyRouteList(desiredRoutes(spec, links, exitLinks, meshLinks))
}

func desiredRoutes(spec domain.PolicySpec, links map[string]netlink.Link,
	exitLinks, meshLinks map[int]netlink.Link) []netlink.Route {
	var routes []netlink.Route
	if spec.HasExits() {
		for _, f := range families {
			if f.nl == netlink.FAMILY_V6 && !slices.ContainsFunc(spec.Interfaces,
				func(pi domain.PolicyInterface) bool { return pi.V6 }) {
				continue
			}
			routes = append(routes, netlink.Route{Table: domain.UnreachableRoutingTable, Dst: defaultDst(f),
				Type: unix.RTN_UNREACHABLE, Family: f.nl})
		}
	}
	for _, pi := range spec.Interfaces {
		link, ok := links[pi.Name]
		if !ok || !spec.HasOverlay() {
			continue
		}
		src := func(a netip.Addr) net.IP { // the interface's first address of the same family
			for _, p := range pi.Addresses {
				if p.Addr().BitLen() == a.BitLen() {
					return p.Addr().AsSlice()
				}
			}
			return nil
		}
		overlay := func(dst *net.IPNet, linkIndex int, a netip.Addr) netlink.Route {
			return netlink.Route{Table: domain.OverlayRoutingTable, Dst: dst, LinkIndex: linkIndex, Src: src(a),
				Scope: unix.RT_SCOPE_LINK, Type: unix.RTN_UNICAST, Family: familyOf(a)}
		}
		remote := map[netip.Prefix]bool{} // peers on another jumper: more specific than the subnet route
		for _, r := range pi.MeshRoutes {
			wgm, ok := meshLinks[r.Mesh]
			if !ok {
				continue // no wgm (yet): the subnet route, or the peer network route below, is used
			}
			remote[r.Dst] = true
			_, dst, _ := net.ParseCIDR(r.Dst.String())
			route := overlay(dst, wgm.Attrs().Index, r.Dst.Addr())
			// shortcut: IPv6 keeps the shared interface source, so this node cannot reach IPv6 peers on other
			// jumpers; add an IPv6 MeshSourceNet when IPv6 tunnels are used
			if r.Dst.Addr().Is4() && spec.MeshIndex > 0 {
				route.Src = domain.MeshSourceIp(spec.MeshIndex).AsSlice()
			}
			routes = append(routes, route)
		}
		for _, p := range pi.Addresses {
			_, dst, _ := net.ParseCIDR(p.Masked().String())
			routes = append(routes, overlay(dst, link.Attrs().Index, p.Addr()))
		}
		for _, p := range pi.PeerNetworks {
			if !remote[p] {
				_, dst, _ := net.ParseCIDR(p.String())
				routes = append(routes, overlay(dst, link.Attrs().Index, p.Addr()))
			}
		}
		for _, e := range pi.Exits {
			wgx, ok := exitLinks[e.Slot]
			if !ok {
				continue
			}
			for _, ip := range e.TunnelIps {
				routes = append(routes, overlay(hostNet(ip), wgx.Attrs().Index, ip))
			}
			for _, f := range families {
				if f.nl == netlink.FAMILY_V6 && !pi.V6 {
					continue
				}
				idx := wgx.Attrs().Index
				routes = append(routes, netlink.Route{LinkIndex: idx, Dst: defaultDst(f),
					Table: domain.ExitRoutingTable(idx), Scope: unix.RT_SCOPE_LINK, Type: unix.RTN_UNICAST, Family: f.nl})
			}
		}
	}
	if spec.HasOverlay() {
		for idx, wgm := range meshLinks { // the replies to that jumper's own traffic, see domain.MeshSourceIp
			routes = append(routes, netlink.Route{Table: domain.OverlayRoutingTable,
				Dst: hostNet(domain.MeshSourceIp(idx)), LinkIndex: wgm.Attrs().Index, Scope: unix.RT_SCOPE_LINK,
				Type: unix.RTN_UNICAST, Family: netlink.FAMILY_V4})
		}
	}
	return routes
}

func applyRouteList(routes []netlink.Route) error {
	want := map[string]bool{}
	for _, r := range routes {
		if err := netlink.RouteReplace(&r); err != nil {
			if ipv6Unavailable(families[1], err, r.Family) {
				continue
			}
			return fmt.Errorf("ip route replace %s table %d: %w", r.String(), r.Table, err)
		}
		want[routeKey(r, r.Family)] = true
	}
	return removeExitRoutes(func(r netlink.Route, fam int) bool { return want[routeKey(r, fam)] })
}

func removeExitRoutes(keep func(r netlink.Route, fam int) bool) error {
	for _, f := range families {
		routes, err := netlink.RouteListFiltered(f.nl, &netlink.Route{Table: unix.RT_TABLE_UNSPEC},
			netlink.RT_FILTER_TABLE)
		if ipv6Unavailable(f, err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("ip route list all tables: %w", err)
		}
		for _, r := range routes {
			if !domain.IsExitRoutingTable(r.Table) || keep(r, f.nl) {
				continue
			}
			if r.Dst == nil {
				r.Dst = defaultDst(f) // RouteDel needs a destination
			}
			if err := netlink.RouteDel(&r); err != nil {
				return fmt.Errorf("ip route del %s table %d: %w", r, r.Table, err)
			}
			slog.Debug("policyroute: removed exit route", "route", r.String(), "table", r.Table)
		}
	}
	return nil
}

// ipv6Unavailable reports (and logs) an IPv6 netlink error, which only disables the IPv6 part of the policy
// on hosts booted without IPv6. The optional ruleFamily restricts the check to rules of that family.
func ipv6Unavailable(f family, err error, ruleFamily ...int) bool {
	if err == nil || f.nl != netlink.FAMILY_V6 || (len(ruleFamily) > 0 && ruleFamily[0] != f.nl) {
		return false
	}
	slog.Warn("policyroute: IPv6 netlink operation failed, IPv6 is not policy routed", "error", err)
	return true
}

// endregion apply

// Verify checks the parts other programs may change: our jumps must stay first (PostUp hooks insert at
// position 1), and the wgx and wgm interfaces and the overlay and exit routes vanish when interfaces are re-created.
func (c *Controller) Verify(ctx context.Context, spec domain.PolicySpec) error {
	if !spec.Enabled() {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	jumps := [][3]string{{"filter", "FORWARD", chainForward}, {"mangle", "PREROUTING", chainMark}}
	if spec.HasOverlay() {
		jumps = append(jumps, [3]string{"mangle", "FORWARD", chainMss})
	}
	if len(natRules(spec, families[0])) > 0 {
		jumps = append(jumps, [3]string{"nat", "POSTROUTING", chainNat})
	}
	if len(spec.Realms) > 0 {
		jumps = append(jumps, [3]string{"filter", chainForward, chainAcl})
	}
	for _, j := range jumps {
		first, err := c.firstRule(ctx, families[0], j[0], j[1])
		if err != nil {
			return err
		}
		if first != "-A "+j[1]+" -j "+j[2] {
			return fmt.Errorf("%s %s does not start with our jump: %q", j[0], j[1], first)
		}
	}
	tables := map[string]int{}
	if spec.HasOverlay() {
		tables["overlay"] = domain.OverlayRoutingTable
	}
	if spec.HasOverlay() && spec.MeshIndex > 0 && spec.MeshKey != "" {
		for _, l := range spec.MeshLinks {
			if _, err := netlink.LinkByName(meshLinkName(l.Index)); err != nil {
				return fmt.Errorf("mesh interface %s is missing", meshLinkName(l.Index))
			}
		}
	}
	for _, pi := range spec.Interfaces {
		if _, err := netlink.LinkByName(pi.Name); err != nil {
			continue // Apply skipped its exits as well
		}
		for _, e := range pi.Exits {
			link, err := netlink.LinkByName(exitLinkName(e.Slot))
			if err != nil {
				return fmt.Errorf("exit interface %s is missing", exitLinkName(e.Slot))
			}
			tables[link.Attrs().Name] = domain.ExitRoutingTable(link.Attrs().Index)
		}
	}
	for name, table := range tables {
		routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: table},
			netlink.RT_FILTER_TABLE)
		if err != nil {
			return err
		}
		if len(routes) == 0 {
			return fmt.Errorf("table %d (%s) is empty", table, name)
		}
	}
	return nil
}

// cleanup removes everything Apply may have added. Errors only mean there was nothing to remove (or the
// host has no iptables/ipset support), so they are logged at debug level.
func (c *Controller) cleanup(ctx context.Context) {
	for _, f := range families {
		c.removeChain(ctx, f, "filter", "FORWARD", chainForward)
		c.removeChain(ctx, f, "filter", chainForward, chainAcl)
		c.removeChain(ctx, f, "mangle", "PREROUTING", chainMark)
		c.removeChain(ctx, f, "nat", "POSTROUTING", chainNat)
		c.removeChain(ctx, f, "mangle", "FORWARD", chainMss)
	}
	if err := c.applyRules(domain.PolicySpec{}, nil, nil); err != nil {
		slog.Debug("policyroute: rule cleanup", "error", err)
	}
	if _, err := c.applyExitLinks(domain.PolicySpec{}, nil); err != nil {
		slog.Debug("policyroute: exit interface cleanup", "error", err)
	}
	if _, err := c.applyMeshLinks(domain.PolicySpec{}, nil); err != nil {
		slog.Debug("policyroute: mesh interface cleanup", "error", err)
	}
	if err := removeExitRoutes(func(netlink.Route, int) bool { return false }); err != nil {
		slog.Debug("policyroute: exit route cleanup", "error", err)
	}
	for _, f := range families {
		for _, kind := range []domain.RoutingListKind{domain.RoutingListBlackhole, domain.RoutingListBypass} {
			for _, dns := range []bool{false, true} {
				name := setName(kind, dns, f)
				for _, n := range []string{name, name + "-tmp"} {
					if err := netlink.IpsetDestroy(n); err == nil {
						slog.Debug("policyroute: destroyed set", "set", n)
					}
				}
			}
		}
	}
	c.removeRealmSets(domain.PolicySpec{})
	c.staticHash = [32]byte{}
}

// ipt runs one iptables/ip6tables command; -w waits for the xtables lock.
func (c *Controller) ipt(ctx context.Context, f family, args ...string) error {
	args = append([]string{"-w"}, args...)
	out, err := exec.CommandContext(ctx, f.ipt, args...).CombinedOutput()
	cmd := f.ipt + " " + strings.Join(args, " ")
	if err != nil { // debug only: some failures are expected (chain exists, nothing to delete)
		slog.Debug("policyroute: command failed", "cmd", cmd, "output", strings.TrimSpace(string(out)))
		return fmt.Errorf("%s: %w: %s", cmd, err, strings.TrimSpace(string(out)))
	}
	slog.Debug("policyroute: applied", "cmd", cmd)
	return nil
}
