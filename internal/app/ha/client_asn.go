package ha

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/h44z/wg-portal/internal/domain"
)

// The asn label of the client statistics, see "ASN" in docs/design/telemetry.md. The client's address is looked up and
// dropped; only who reported from which network is kept, in memory, to count the users of a network.

const (
	networkUnknown = "unknown"      // no table, or the address is in none of its networks
	networkOther   = "other"        // a network with too few users to name it
	networkUsers   = 5              // from this many distinct users on a network is named; StatsDisclaimer promises it
	networkMemory  = 24 * time.Hour // how long a user counts, StatsDisclaimer too
)

type asnRange struct {
	from, to netip.Addr
	asn      uint32
}

type asnTable struct {
	ranges []asnRange // sorted, not overlapping
	names  map[uint32]string
}

// parseAsnTable reads iptoasn.com's ip2asn-combined.tsv: first address, last address, AS number, country, name.
func parseAsnTable(r io.Reader) (*asnTable, error) {
	t := &asnTable{names: map[uint32]string{}}
	sc := bufio.NewScanner(r)
	for line := 1; sc.Scan(); line++ {
		f := strings.SplitN(sc.Text(), "\t", 5)
		if len(f) != 5 {
			return nil, fmt.Errorf("line %d: want 5 columns separated by tabs, got %d", line, len(f))
		}
		asn, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("line %d: AS number: %w", line, err)
		}
		if asn == 0 { // not routed
			continue
		}
		from, err := netip.ParseAddr(f[0])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		to, err := netip.ParseAddr(f[1])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		t.ranges = append(t.ranges, asnRange{from, to, uint32(asn)})
		if _, ok := t.names[uint32(asn)]; !ok {
			name, _, _ := strings.Cut(f[4], " - ")
			name = strings.TrimPrefix(name, "AS"+f[2]+" ") // the label starts with it anyway
			t.names[uint32(asn)] = strings.ToValidUTF8(name[:min(len(name), 32)], "")
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(t.ranges) == 0 {
		return nil, fmt.Errorf("no networks in it")
	}
	slices.SortFunc(t.ranges, func(a, b asnRange) int { return a.from.Compare(b.from) })
	return t, nil
}

// lookup returns the AS number of ip, 0 if the table does not have it.
func (t *asnTable) lookup(ip netip.Addr) uint32 {
	ip = ip.Unmap()
	i := sort.Search(len(t.ranges), func(i int) bool { return ip.Less(t.ranges[i].from) }) - 1
	if i < 0 || t.ranges[i].to.Less(ip) {
		return 0
	}
	return t.ranges[i].asn
}

// refreshAsnTable loads statistics.asn_database again after the admin replaced it, and forgets old reporters.
func (m *Manager) refreshAsnTable(context.Context) {
	path := m.cfg.Statistics.AsnDatabase
	info, err := os.Stat(path)
	if err != nil {
		slog.Warn("client stats: no ASN database, networks are unknown or as loaded before", "error", err)
	} else if !info.ModTime().Equal(m.asnModTime) {
		if err := m.loadAsnTable(path); err != nil {
			slog.Warn("client stats: cannot read the ASN database", "file", path, "error", err)
		} else {
			m.asnModTime = info.ModTime()
		}
	}
	if m.stats != nil {
		m.statsMu.Lock()
		defer m.statsMu.Unlock()
		m.publishReporters()
	}
}

func (m *Manager) loadAsnTable(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	t, err := parseAsnTable(f)
	if err != nil {
		return err
	}
	m.asnTable.Store(t)
	slog.Info("client stats: loaded the ASN database", "file", path, "ranges", len(t.ranges))
	return nil
}

// reporter is who counts as one: a user, or one of our own hosts. All peers without a user are one reporter, as they may
// be one person.
type reporter struct {
	user domain.UserIdentifier
	host domain.PeerIdentifier
}

// clientNetwork records that peer reported from ip and returns the asn label for its figures.
func (m *Manager) clientNetwork(peer *domain.Peer, ip string) string {
	t := m.asnTable.Load()
	addr, err := netip.ParseAddr(ip)
	if t == nil || err != nil {
		return networkUnknown
	}
	asn := t.lookup(addr)
	if asn == 0 {
		return networkUnknown
	}
	r := reporter{user: peer.UserIdentifier}
	if m.isOwnHost(peer.Identifier) {
		r = reporter{host: peer.Identifier}
	}
	m.statsMu.Lock()
	defer m.statsMu.Unlock()
	if m.reporters == nil {
		m.reporters = map[uint32]map[reporter]time.Time{}
	}
	if m.reporters[asn] == nil {
		m.reporters[asn] = map[reporter]time.Time{}
	}
	m.reporters[asn][r] = m.now()
	m.publishReporters()
	return m.networkLabel(asn, r)
}

// isOwnHost: a peer the admin listed as our own, so its network is no secret.
func (m *Manager) isOwnHost(id domain.PeerIdentifier) bool {
	return slices.Contains(m.cfg.Statistics.OwnHosts, string(id))
}

// networkLabel needs statsMu.
func (m *Manager) networkLabel(asn uint32, r reporter) string {
	users := 0
	for other := range m.reporters[asn] {
		if other.host == "" {
			users++
		}
	}
	if r.host == "" && users < networkUsers {
		return networkOther
	}
	name := ""
	if t := m.asnTable.Load(); t != nil {
		name = t.names[asn]
	}
	return strings.TrimSpace(fmt.Sprintf("AS%d %s", asn, name))
}

// publishReporters drops the reporters older than networkMemory and counts the rest per label. It needs statsMu.
func (m *Manager) publishReporters() {
	counts := map[string]int{}
	for asn, seen := range m.reporters {
		for r, at := range seen {
			if m.now().Sub(at) >= networkMemory {
				delete(seen, r)
			}
		}
		for r := range seen {
			counts[m.networkLabel(asn, r)]++
		}
		if len(seen) == 0 {
			delete(m.reporters, asn)
		}
	}
	m.stats.SetClientReporters(counts)
}
