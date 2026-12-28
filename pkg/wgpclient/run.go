package wgpclient

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

const pollInterval = 30 * time.Second

const defaultStatePath = "/var/lib/wgp-client/state.json"

func loadState(path string) (*clientapi.PollResponse, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var resp clientapi.PollResponse
	return &resp, json.Unmarshal(raw, &resp)
}

func saveJson(path string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

// Hooks connect Run to its host, InnoAccess; the zero value runs standalone.
type Hooks struct {
	StatePath string          // the cache of the last poll answer; "" = defaultStatePath
	Report    func(Live)      // called after every round with what the tunnel does now
	PollNow   <-chan struct{} // poll at once, e.g. after the exit was changed
	Strategy  func() string   // the transport to use (clientapi.Transport*), asked every round; nil = the config's
	// ShareStats: the user lets the coordinator have the connection quality (StatsDisclaimer), asked every round;
	// nil = as the config says
	ShareStats func() bool
	// Direct: the user's own direct rules, asked every round; nil = as the config says
	Direct func() UserDirect
	// NoNXDomain: the DNS forwarder always runs, and a name that does not exist gets an empty answer. For Windows: after
	// NXDOMAIN it waits 12 s for the DNS servers of the other network cards, which the DNS lock blocks.
	NoNXDomain bool
	Probe      Prober // runs the transport probes if this is one of our own hosts (tunprobe.Measure); nil = cannot
	Tunnel     Tunnel // the tunnel to drive; nil = a WireGuard interface of this host (Linux)
	Interface  string // its name; "" = wgp0
	Userspace  bool   // WireGuard in this process (wireguard-go) even if the kernel has it
}

// ExitLinkPrefix names an exit host's links to the jumpers: wgpj<MeshIndex>.
const ExitLinkPrefix = "wgpj"

// Live is what the running config does now.
type Live struct {
	Exit         bool   // the coordinator made this host an exit: no tunnel, the ExitLinkPrefix links carry the traffic
	Jumper       string // the jumper in use, or the config's endpoint before any coordinator answer
	NodeId       string // its node id, "" before any coordinator answer
	JumperIp     string // its address inside the tunnel, "" likewise
	Transport    string // how it is reached now (clientapi.Transport*)
	Jumpers      []clientapi.Jumper
	Exits        []clientapi.Exit
	AssignedExit string // as in clientapi.PollResponse
	// PreferredJumper is the node the client chose, "" = any (clientapi.PollResponse)
	PreferredJumper string
	SplitTunnel     bool // no usable exit
	FullTunnel      bool // internet traffic goes to an exit (client.fullTunnel)
	Direct          DirectState
}

func (h Hooks) client(cfg *Config, pickExit bool) *client {
	tun := h.Tunnel
	if tun == nil {
		tun = newTunnel(cfg, cmp.Or(h.Interface, "wgp0"), h.Userspace)
	}
	c := newClient(cfg, tun, pickExit)
	if h.Strategy != nil {
		c.strategy = h.Strategy
	}
	if h.Direct != nil {
		c.direct.user = h.Direct
	}
	c.direct.noNXDomain = h.NoNXDomain
	return c
}

func (h Hooks) report(c *client, exit bool) {
	if h.Report == nil {
		return
	}
	if exit { // the client is stopped, its fields are stale
		h.Report(Live{Exit: true})
		return
	}
	l := Live{SplitTunnel: c.noExit, FullTunnel: c.fullTunnel(), Direct: c.direct.report()}
	if c.addr.IsValid() {
		l.Jumper, l.Transport = jumperName(c.jumper, c.addr), c.via.Kind
	}
	if c.resp != nil {
		l.Jumpers, l.Exits, l.AssignedExit = c.resp.Jumpers, c.resp.Exits, c.resp.AssignedExit
		l.PreferredJumper = c.resp.PreferredJumper
		l.NodeId, l.JumperIp = c.jumper.NodeId, c.resp.JumperIp
	}
	h.Report(l)
}

// Run is the service until ctx ends: it polls the coordinator every 30 s and applies the answer; in client mode
// the health loop runs every 5 s. Calls to the coordinator run in the background, so a coordinator that is down
// never delays the health loop. Only signed answers are cached, so a start without the coordinator still knows the
// mode and the jumpers. Everything it configured is removed when it stops.
func Run(ctx context.Context, cfg *Config, version string, h Hooks) error {
	if !cfg.Managed() {
		return runPlain(ctx, cfg, h)
	}
	coordinator, err := NewCoordinator(cfg)
	if err != nil {
		return err
	}
	statePath := h.StatePath
	if statePath == "" {
		statePath = defaultStatePath
	}
	cached, err := loadState(statePath)
	if err != nil {
		cached = nil
		slog.Info("no cached coordinator answer", "file", statePath, "error", err)
	} else if len(cached.Transports) == 0 { // cached before they were turned on; the config may be newer
		cached.Transports = cfg.Transports
	}
	c := h.client(cfg, cached == nil)
	// the auto strategy starts with the transport that worked last
	autoPath := strings.TrimSuffix(statePath, filepath.Ext(statePath)) + ".transport"
	if raw, err := os.ReadFile(autoPath); err == nil {
		c.autoKind = strings.TrimSpace(string(raw))
		c.autoSaved = c.autoKind
	}
	c.autoWorked = func(kind string) {
		err := os.MkdirAll(filepath.Dir(autoPath), 0o700)
		if err == nil {
			err = os.WriteFile(autoPath, []byte(kind+"\n"), 0o600)
		}
		if err != nil {
			slog.Warn("cannot remember the working transport", "file", autoPath, "error", err)
		}
	}
	if c.direct.saved, err = loadSavedRules(statePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Warn("cannot read the cached direct rules", "error", err)
	}
	mode := ""               // before any answer: client mode with the config's endpoint
	waiting := cached == nil // a first start waits for the first poll: an exit host must not come up as a client
	defer func() {
		if err := removeExit(); err != nil {
			slog.Warn("exit mode cleanup failed", "error", err)
		}
		c.stop()
	}()

	type answer struct {
		resp    *clientapi.PollResponse
		err     error
		setExit *string
		rules   *clientapi.DirectRules // set if they changed
	}
	answers := make(chan answer, 1)
	busy, pollFailed := false, false
	shareStats := h.ShareStats
	if shareStats == nil {
		shareStats = func() bool { return cfg.ShareStats }
	}
	var probes []clientapi.ProbeStats // for the next poll
	ask := func(setExit *string) {    // shortcut: a request while another runs is dropped; both are retried later
		if busy {
			return
		}
		busy = true
		var stats *clientapi.Stats
		var control netip.AddrPort
		path, haveRules := c.path(), c.direct.saved.Hash
		if setExit == nil {
			// a window lost with its poll is not sent later, nor is the one after it: the host was offline in it
			if s := c.quality.take(); shareStats() && !pollFailed && mode != clientapi.ModeExit {
				stats, control = s, c.controlAddr()
				stats.CanProbe, stats.Probes = h.Probe != nil, probes
			}
			probes = nil
		}
		go func() {
			callCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			a := answer{setExit: setExit}
			if setExit == nil {
				measureControl(callCtx, stats, path, control)
				a.resp, a.err = coordinator.poll(callCtx, version, stats)
			} else {
				a.resp, a.err = coordinator.SetExit(callCtx, *setExit)
			}
			if a.err == nil && a.resp.DirectRules != "" && a.resp.DirectRules != haveRules {
				rules, err := coordinator.directRules(callCtx)
				if err != nil { // the next poll tries again
					slog.Warn("cannot fetch the direct rules, keeping the last known ones", "error", err)
				} else {
					a.rules = rules
				}
			}
			answers <- a
		}()
	}
	apply := func(resp *clientapi.PollResponse) {
		if resp.Mode == clientapi.ModeExit {
			if mode != resp.Mode {
				c.stop()
			}
			if err := applyExit(cfg, resp); err != nil {
				slog.Error("exit mode failed", "error", err)
			}
			mode = resp.Mode
			return
		}
		if mode != resp.Mode { // also at start: a previous run may have left exit mode behind
			if err := removeExit(); err != nil {
				slog.Warn("exit mode cleanup failed", "error", err)
			}
		}
		mode = resp.Mode
		if exit, ok := c.update(resp); ok {
			ask(&exit)
		}
	}
	health := func() {
		if mode == clientapi.ModeExit || waiting {
			return
		}
		share := shareStats() // before the round: the user may agree while it runs
		exit, ok := c.tick(ctx)
		if !share { // nothing from before the user agreed is ever sent
			c.quality = quality{}
		}
		if ok {
			ask(&exit)
		}
	}

	current := cached
	var probePeer *clientapi.Probe
	if current != nil {
		apply(current)
	}
	ask(nil)
	health()
	pollTicker := time.NewTicker(pollInterval)
	defer pollTicker.Stop()
	healthTicker := time.NewTicker(healthInterval)
	defer healthTicker.Stop()
	// a random start: the hosts must not probe all at once, they would measure each other
	probeTimer := time.NewTimer(time.Minute + rand.N(time.Minute))
	defer probeTimer.Stop()
	probed := make(chan []clientapi.ProbeStats, 1)
	for {
		h.report(c, mode == clientapi.ModeExit)
		select {
		case <-ctx.Done():
			return nil
		case <-pollTicker.C:
			ask(nil)
		case <-h.PollNow: // shortcut: dropped while a poll runs, the next one follows within 30 s
			ask(nil)
		case <-healthTicker.C:
			health()
		case <-probeTimer.C:
			probeTimer.Reset(probeInterval)
			if h.Probe != nil && shareStats() && !pollFailed && mode == clientapi.ModeClient && probePeer != nil {
				resp, mtu := *current, c.mtu()
				resp.Probe = probePeer
				go func() { probed <- probeLinks(ctx, cfg, &resp, mtu, h.Probe) }()
			}
		case probes = <-probed:
		case a := <-answers:
			busy, waiting = false, false
			if a.setExit == nil {
				pollFailed = a.err != nil
			}
			if a.err == nil {
				c.polledAt = c.now()
			}
			if a.err != nil && a.setExit != nil {
				slog.Warn("exit failover impossible: coordinator unreachable", "exit", *a.setExit, "error", a.err)
				continue
			}
			if a.err != nil {
				slog.Warn("poll failed, keeping the last known configuration", "error", a.err)
				if current != nil {
					apply(current) // re-applies exit mode, as before
				}
				continue
			}
			current = a.resp
			if a.rules != nil || a.resp.DirectRules == "" {
				c.direct.saved = savedRules{Hash: a.resp.DirectRules, Rules: a.rules}
				if err := saveJson(directRulesPath(statePath), c.direct.saved); err != nil {
					slog.Warn("cannot cache the direct rules", "error", err)
				}
			}
			if a.resp.Probe != nil { // not in every answer; the cache of the answer must not hold its key
				probePeer, a.resp.Probe = a.resp.Probe, nil
			}
			if err := saveJson(statePath, a.resp); err != nil {
				slog.Warn("cannot cache the coordinator answer", "file", statePath, "error", err)
			}
			var ips []netip.Addr
			for _, s := range a.resp.CoordinatorIps {
				if ip, err := netip.ParseAddr(s); err == nil {
					ips = append(ips, ip)
				}
			}
			if len(ips) > 0 {
				coordinator.SetIps(ips) // safe: no call is in flight
			}
			apply(a.resp)
		}
	}
}

// runPlain keeps the tunnel of a plain config up: the config's endpoint, no coordinator, no failover or exits.
func runPlain(ctx context.Context, cfg *Config, h Hooks) error {
	slog.Info("plain config (no # wgp-coordinator lines): no failover, no exits")
	c := h.client(cfg, false)
	defer c.stop()
	t := time.NewTicker(healthInterval)
	defer t.Stop()
	for {
		if !c.addr.IsValid() {
			c.start() // shortcut: the endpoint name is resolved once; restart the service after it moves
		} else {
			c.applyTunnel(false) // recreates a deleted interface, follows changes of the host's networks
		}
		h.report(c, false)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}
