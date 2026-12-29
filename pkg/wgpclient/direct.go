package wgpclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/h44z/wg-portal/pkg/clientapi"
	"github.com/h44z/wg-portal/pkg/routelist"
)

// Direct rules, see docs/design/client-routing.md: websites, networks and apps that leave from this host's own address
// instead of the exit. The rules come from the coordinator and the user. The core decides which addresses are direct
// and learns those of websites with a DNS forwarder on the tunnel address; the platform (DirectTunnel) routes them.
// What the coordinator blackholes is never direct: without its rules nothing is.

// Learned addresses stay at least this long: programs reuse an address after its DNS record expired, and must not
// reach the site from the exit then.
const minLearned = 10 * time.Minute

var globalV6 = netip.MustParsePrefix("2000::/3")

// Direct is what leaves beside the tunnel. The zero value is nothing.
type Direct struct {
	// Prefixes are direct for every program. They do not overlap Keep.
	Prefixes []netip.Prefix
	// Websites: there are rules for names, so Prefixes grow whenever one is looked up.
	Websites bool
	// AppsAllowed: programs may be direct. Apps are the user's (executable paths on Windows); on Linux they are started
	// with a command instead.
	AppsAllowed bool
	Apps        []string
	// Keep stays in the tunnel even for direct programs: the VPN's own networks, its DNS servers and the blackholes.
	Keep []netip.Prefix
	// Dns is the forwarder's address, which must be the system's only DNS server; invalid: the config's servers.
	Dns netip.Addr
}

// DirectTunnel is a Tunnel that can leave traffic out.
type DirectTunnel interface {
	// ApplyDirect makes d the current state and returns once it is in force. It is called after every Apply, at least
	// every healthInterval with the same d (follow changes of the host's networks then), and for every newly learned
	// address, from other goroutines than Apply. Connections that are open must keep their path.
	ApplyDirect(d Direct) error
	// FlushDns empties the system's DNS cache: names cached before a rule existed never pass the forwarder.
	FlushDns()
}

// UserDirect are the user's own direct rules.
type UserDirect struct {
	Entries     []string // domains, IPs and CIDRs
	Apps        []string // executable paths, Windows only
	IgnoreAdmin bool     // without the admins' direct lists; their blackholes always apply
}

// DirectState is what the direct rules do now.
type DirectState struct {
	Active    bool   // some rule applies
	Addresses int    // direct networks and learned addresses
	Problem   string // why (some of) the rules do not work, "" = they do
}

// savedRules is the cache of the coordinator's rules, next to that of its last answer.
type savedRules struct {
	Hash  string
	Rules *clientapi.DirectRules
}

func directRulesPath(statePath string) string {
	return strings.TrimSuffix(statePath, filepath.Ext(statePath)) + ".direct"
}

// LoadDirectRules returns the coordinator's direct rules cached next to the state file (Hooks.StatePath).
func LoadDirectRules(statePath string) (*clientapi.DirectRules, error) {
	s, err := loadSavedRules(statePath)
	return s.Rules, err
}

func loadSavedRules(statePath string) (savedRules, error) {
	var s savedRules
	raw, err := os.ReadFile(directRulesPath(statePath))
	if err == nil {
		err = json.Unmarshal(raw, &s)
	}
	if err == nil && s.Rules == nil {
		err = errors.New("no rules in it")
	}
	return s, err
}

func (c *Coordinator) directRules(ctx context.Context) (*clientapi.DirectRules, error) {
	var rules clientapi.DirectRules
	return &rules, c.call(ctx, http.MethodGet, "/api/v1/client/direct", nil, &rules)
}

// directNets are the networks sync decides with, from the client's state.
type directNets struct {
	full  bool           // internet traffic goes into the tunnel; otherwise it is direct anyway
	vpn   []netip.Prefix // never direct
	local []netip.Prefix // beside the tunnel already: the host's networks, the jumpers and the coordinator
}

type director struct {
	cfg   *Config
	tun   DirectTunnel // nil: this platform has no direct rules
	user  func() UserDirect
	now   func() time.Time
	dns   *routelist.Forwarder
	saved savedRules // the coordinator's; Rules nil: none yet, nothing is direct

	noNXDomain bool // Hooks.NoNXDomain

	mu      sync.Mutex // guards everything below; the forwarder learns while the client loop syncs
	inputs  string     // what the fields up to problem were built from
	matcher routelist.Matcher
	never   []netip.Prefix // vpn, local and the blackholes
	no6     bool           // the host itself has no IPv6 internet: direct websites must use IPv4
	state   Direct         // without the learned addresses
	problem string         // of the rules
	failed  string         // of the last ApplyDirect
	learned map[netip.Addr]time.Time
}

func newDirector(cfg *Config, tun Tunnel, now func() time.Time) *director {
	d := &director{cfg: cfg, now: now, learned: map[netip.Addr]time.Time{}, user: func() UserDirect { return cfg.Direct }}
	d.tun, _ = tun.(DirectTunnel)
	d.dns = routelist.NewForwarder(d.answer)
	d.dns.OnlyThisHost = true
	return d
}

// sync brings the platform in line with the rules, the networks and the learned addresses.
func (d *director) sync(n directNets) {
	if d.tun == nil {
		return
	}
	user := d.user()
	d.mu.Lock()
	defer d.mu.Unlock()
	inputs := fmt.Sprintf("%+v|%+v|%s", n, user, d.saved.Hash)
	flush := false
	if inputs != d.inputs {
		flush = d.build(n, user)
		d.inputs = inputs
	}
	for a, until := range d.learned {
		if d.now().After(until) {
			delete(d.learned, a)
		}
	}

	// the forwarder answers before the system asks it, and until the system asks another one
	var addr netip.Addr
	if len(d.matcher) > 0 || d.noNXDomain && len(d.cfg.Addresses) > 0 && len(d.upstreams()) > 0 {
		addr = d.cfg.Addresses[0].Addr()
		d.dns.Sync([]netip.Addr{addr}, d.upstreams())
	}
	d.state.Dns = netip.Addr{}
	if addr.IsValid() && d.dns.Listening(addr) {
		d.state.Dns = addr
	}
	d.push()
	if !addr.IsValid() {
		d.dns.Sync(nil, nil)
	}
	if flush {
		d.tun.FlushDns()
	}
}

// build computes the rules from the inputs. It reports whether names must be looked up again.
func (d *director) build(n directNets, user UserDirect) bool {
	old := d.matcher
	d.matcher, d.never, d.state, d.problem = routelist.Matcher{}, nil, Direct{}, ""
	if !n.full {
		return len(old) > 0
	}
	if d.saved.Rules == nil {
		if len(user.Entries)+len(user.Apps) > 0 {
			d.problem = "the coordinator has not sent its rules yet, or is too old for direct rules"
		}
		return len(old) > 0
	}

	var list routelist.List
	var invalid []string
	for _, e := range user.Entries {
		l, err := routelist.Parse(e)
		if err != nil {
			invalid = append(invalid, e)
			continue
		}
		list.Prefixes, list.Domains = append(list.Prefixes, l.Prefixes...), append(list.Domains, l.Domains...)
	}
	if len(invalid) > 0 {
		d.problem = "invalid entries: " + strings.Join(invalid, ", ")
	}
	if !user.IgnoreAdmin {
		list.Prefixes = append(list.Prefixes, prefixes(d.saved.Rules.Prefixes)...)
		list.Domains = append(list.Domains, d.saved.Rules.Domains...)
	}
	for _, name := range list.Domains {
		d.matcher[name] = routelist.Direct
	}
	if len(d.matcher) > 0 && (len(d.cfg.Addresses) == 0 || len(d.upstreams()) == 0) {
		d.matcher, d.problem = routelist.Matcher{}, "the config has no DNS server: websites cannot be direct"
	}

	vpn := slices.Clone(n.vpn)
	for _, s := range d.cfg.Dns {
		if ip, err := netip.ParseAddr(s); err == nil {
			vpn = append(vpn, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	blackhole := prefixes(d.saved.Rules.Blackhole)
	d.never = slices.Concat(vpn, blackhole, n.local)
	d.no6 = !slices.ContainsFunc(n.local, func(p netip.Prefix) bool { return globalV6.Overlaps(p) })
	d.state = Direct{Prefixes: SubtractPrefixes(list.Prefixes, d.never), Websites: len(d.matcher) > 0, AppsAllowed: true, Apps: user.Apps,
		Keep: append(vpn, SubtractPrefixes(blackhole, n.local)...)}

	for a := range d.learned { // the rule it came from may be gone, open connections live on
		if d.isNever(a) || !isSubset(old, d.matcher) {
			delete(d.learned, a)
		}
	}
	return !isSubset(d.matcher, old) || !isSubset(old, d.matcher)
}

// isSubset: every domain of a is in b.
func isSubset(a, b routelist.Matcher) bool {
	for name := range a {
		if _, ok := b[name]; !ok {
			return false
		}
	}
	return true
}

func (d *director) isNever(a netip.Addr) bool {
	return slices.ContainsFunc(d.never, func(p netip.Prefix) bool { return p.Contains(a) })
}

// upstreams are the config's DNS servers, which are asked through the tunnel.
func (d *director) upstreams() []string {
	var out []string
	for _, s := range d.cfg.Dns {
		if ip, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.AddrPortFrom(ip, 53).String())
		}
	}
	return out
}

// push applies the state and the learned addresses. The caller holds mu.
func (d *director) push() {
	s := d.state
	s.Prefixes = slices.Clone(s.Prefixes)
	for a := range d.learned {
		if d.state.AppsAllowed { // the rules are in force
			s.Prefixes = append(s.Prefixes, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	slices.SortFunc(s.Prefixes, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	s.Prefixes = slices.Compact(s.Prefixes)
	failed := ""
	if err := d.tun.ApplyDirect(s); err != nil {
		failed = err.Error()
	}
	if failed != "" && failed != d.failed {
		slog.Error("cannot apply the direct rules", "error", failed)
	}
	d.failed = failed
}

// answer sees every DNS answer before the program that asked: the addresses of a direct website are direct by then.
func (d *director) answer(resp []byte) []byte {
	var p dnsmessage.Parser
	if h, err := p.Start(resp); d.noNXDomain && err == nil && h.RCode == dnsmessage.RCodeNameError {
		return routelist.Empty(resp)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	kind, hits := routelist.Answer(resp, d.matcher)
	if kind != routelist.Direct {
		return resp
	}
	changed := false
	for _, h := range hits {
		if d.isNever(h.Addr) {
			continue
		}
		if _, ok := d.learned[h.Addr]; !ok {
			changed = true
		}
		until := d.now().Add(max(time.Duration(h.Timeout)*time.Second, minLearned))
		if until.After(d.learned[h.Addr]) {
			d.learned[h.Addr] = until
		}
	}
	if changed {
		d.push()
	}
	// HTTPS records (RFC 9460) carry addresses of their own; without them browsers use the A and AAAA records. An IPv6
	// address the host cannot reach itself would go into the tunnel.
	if q := queryType(resp); q == 65 || q == dnsmessage.TypeAAAA && d.no6 {
		return routelist.Empty(resp)
	}
	return resp
}

func queryType(msg []byte) dnsmessage.Type {
	var p dnsmessage.Parser
	if _, err := p.Start(msg); err != nil {
		return 0
	}
	q, _ := p.Question()
	return q.Type
}

func (d *director) stop() {
	if d.tun == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.matcher, d.state, d.inputs, d.problem = nil, Direct{}, "", ""
	d.learned = map[netip.Addr]time.Time{}
	d.push()
	d.dns.Sync(nil, nil)
}

func (d *director) report() DirectState {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := DirectState{Addresses: len(d.state.Prefixes) + len(d.learned), Problem: d.problem}
	s.Active = len(d.matcher)+len(d.state.Prefixes)+len(d.state.Apps) > 0
	if d.failed != "" {
		s.Problem = d.failed
	} else if len(d.matcher) > 0 && !d.state.Dns.IsValid() {
		s.Problem = "websites cannot be direct: another program uses port 53 on the tunnel address"
	}
	return s
}

func prefixes(ss []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// SubtractPrefixes returns ps without xs. It is subtract for long lists: most of xs overlap no p.
func SubtractPrefixes(ps, xs []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range ps {
		var overlapping []netip.Prefix
		for _, x := range xs {
			if x.Overlaps(p) {
				overlapping = append(overlapping, x)
			}
		}
		out = append(out, subtract([]netip.Prefix{p}, overlapping)...)
	}
	return out
}
