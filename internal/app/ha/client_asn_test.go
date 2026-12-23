package ha

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/h44z/wg-portal/internal/domain"
	"github.com/h44z/wg-portal/pkg/clientapi"
)

const asnTsv = "203.0.113.0\t203.0.113.127\t64500\tRU\tEXAMPLE-AS - Example, Inc.\n" +
	"203.0.113.128\t203.0.113.255\t0\tNone\tNot routed\n" +
	"198.51.100.0\t198.51.100.255\t64501\tDE\tAS64501 Other SAS\n" +
	"2001:db8::\t2001:db8:ffff:ffff:ffff:ffff:ffff:ffff\t64502\tFR\tSIX\n"

func TestAsnTable(t *testing.T) {
	table, err := parseAsnTable(strings.NewReader(asnTsv))
	require.NoError(t, err)
	for ip, want := range map[string]uint32{"203.0.113.0": 64500, "203.0.113.127": 64500, "203.0.113.128": 0,
		"198.51.100.7": 64501, "198.51.99.255": 0, "::ffff:203.0.113.1": 64500, "2001:db8::1": 64502, "2001:db9::": 0,
		"10.0.0.1": 0, "255.0.0.1": 0} {
		assert.Equal(t, want, table.lookup(netip.MustParseAddr(ip)), ip)
	}
	assert.Equal(t, "EXAMPLE-AS", table.names[64500])
	assert.Equal(t, "Other SAS", table.names[64501])
	for _, bad := range []string{"", "1.0.0.0\t1.0.0.1\t5\n", "1.0.0.0\tx\t5\tRU\tA\n", "<html>"} {
		_, err := parseAsnTable(strings.NewReader(bad))
		assert.Error(t, err, bad)
	}
}

func TestClientNetwork(t *testing.T) {
	m, repo, cfg := newTestManager(t)
	ctx := domain.SetUserInfo(context.Background(), domain.SystemAdminContextUserInfo())
	require.NoError(t, repo.SaveHaNode(ctx, &domain.HaNode{NodeId: "node-a", PublicIp: "203.0.113.10"}))
	cfg.Statistics.AsnDatabase = filepath.Join(t.TempDir(), "asn.tsv")
	cfg.Statistics.OwnHosts = []string{"own"}
	require.NoError(t, repo.SaveInterface(ctx, "wg0", func(*domain.Interface) (*domain.Interface, error) {
		return &domain.Interface{Identifier: "wg0", Type: domain.InterfaceTypeServer}, nil
	}))
	addPeer := func(id, user string) {
		require.NoError(t, repo.SavePeer(ctx, domain.PeerIdentifier(id), func(*domain.Peer) (*domain.Peer, error) {
			return &domain.Peer{Identifier: domain.PeerIdentifier(id), InterfaceIdentifier: "wg0",
				UserIdentifier: domain.UserIdentifier(user)}, nil
		}))
	}
	now := time.Unix(1_000_000, 0)
	m.now = func() time.Time { return now }
	sink := &fakeStatsSink{}
	m.SetStatsSink(sink)
	report := func(peer, ip string) string {
		sink.asn = nil
		now = now.Add(statsInterval)
		m.ClientStats(ctx, domain.PeerIdentifier(peer), ip,
			&clientapi.Stats{Links: []clientapi.LinkStats{{Jumper: "node-a", Transport: "awg"}}})
		require.Len(t, sink.asn, 1)
		return sink.asn[0]
	}
	addPeer("own", "")
	assert.Equal(t, "unknown", report("own", "203.0.113.1"), "no table yet")
	m.refreshAsnTable(ctx)
	require.NoError(t, os.WriteFile(cfg.Statistics.AsnDatabase, []byte(asnTsv), 0o600))
	m.refreshAsnTable(ctx)

	assert.Equal(t, "AS64500 EXAMPLE-AS", report("own", "203.0.113.1"), "our own host is named at once")
	assert.Equal(t, "unknown", report("own", "10.0.0.1"))
	for i := range 6 { // six devices of one user, and six of nobody: two users
		addPeer(fmt.Sprint("same", i), "same")
		addPeer(fmt.Sprint("nobody", i), "")
		assert.Equal(t, "other", report(fmt.Sprint("same", i), "203.0.113.2"))
		assert.Equal(t, "other", report(fmt.Sprint("nobody", i), "203.0.113.2"))
	}
	assert.Equal(t, map[string]int{"AS64500 EXAMPLE-AS": 1, "other": 2}, sink.reporters)
	for i, want := range []string{"other", "other", "AS64500 EXAMPLE-AS"} {
		addPeer(fmt.Sprint("p", i), fmt.Sprint("user", i))
		assert.Equal(t, want, report(fmt.Sprint("p", i), "203.0.113.3"))
	}
	assert.Equal(t, map[string]int{"AS64500 EXAMPLE-AS": 6}, sink.reporters)

	now = now.Add(networkMemory)
	assert.Equal(t, "other", report("p0", "203.0.113.3"), "the others are forgotten")
	assert.Equal(t, map[string]int{"other": 1}, sink.reporters)
}
