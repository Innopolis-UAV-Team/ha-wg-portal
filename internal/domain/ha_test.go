package domain

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestPeerLocations(t *testing.T) {
	now := time.Now()
	at := func(ago time.Duration) *time.Time { v := now.Add(-ago); return &v }
	s := func(node string, peer PeerIdentifier, ago time.Duration) HaPeerSession {
		return HaPeerSession{NodeId: node, PeerIdentifier: peer, LastHandshake: at(ago)}
	}
	db := []HaPeerSession{
		s("a", "moved", 100*time.Second), s("b", "moved", 10*time.Second), // freshest handshake wins: b
		s("a", "stays", 5*time.Second),
		s("a", "tie", 7*time.Second), s("b", "tie", 7*time.Second), // equal: the lowest node id
		s("b", "roamed", 3*time.Second), // the kernel of a saw it later than the DB knows
		s("b", "probe", time.Second), s("b", "exit", time.Second),
		{NodeId: "b", PeerIdentifier: "nohandshake"},
	}
	local := []HaPeerSession{
		s("a", "roamed", time.Second),      // kernel-newer guard: local
		s("a", "moved", 50*time.Second),    // older than b's: not local
		s("a", "localonly", 2*time.Second), // not in the DB yet
	}
	got := PeerLocations(db, local, map[PeerIdentifier]bool{"probe": true}, map[PeerIdentifier]bool{"exit": true})
	assert.Equal(t, map[PeerIdentifier]string{"moved": "b", "stays": "a", "tie": "a", "roamed": "a",
		"localonly": "a"}, got)
}

func TestEnforcesRealms(t *testing.T) {
	now, before := time.Now(), time.Now().Add(-time.Minute)
	for _, c := range []struct {
		heartbeat, enforced *time.Time
		want                bool
	}{{&now, &now, true}, {&now, &before, false}, {&now, nil, false}, {nil, nil, false}} {
		if got := (HaNode{LastHeartbeat: c.heartbeat, RealmsEnforcedAt: c.enforced}).EnforcesRealms(); got != c.want {
			t.Errorf("%v, %v: got %v", c.heartbeat, c.enforced, got)
		}
	}
}

func TestStatsLeader(t *testing.T) {
	now := time.Now()
	fresh, stale := now.Add(-5*time.Second), now.Add(-5*time.Minute)
	nodes := []HaNode{{NodeId: "c", LastHeartbeat: &fresh}, {NodeId: "a", LastHeartbeat: &stale},
		{NodeId: "b", LastHeartbeat: &fresh}, {NodeId: "0"}}
	assert.Equal(t, "b", StatsLeader(nodes, now, time.Minute)) // a is the lowest, but its heartbeat is stale
	assert.Equal(t, "", StatsLeader(nodes[1:2], now, time.Minute))
}

func TestEffectiveEndpoint(t *testing.T) {
	assert.Equal(t, "203.0.113.1:51820", HaNode{PublicIp: "203.0.113.1"}.EffectiveEndpoint(51820))
	assert.Equal(t, "b.vpn.example.com:51820",
		HaNode{PublicIp: "203.0.113.1", Endpoint: "b.vpn.example.com:51820"}.EffectiveEndpoint(51821))
}

// A writer whose clock is an hour behind is fresh while its timestamp keeps changing and dead once it stops; the
// change proves the offset.
func TestWriterClock(t *testing.T) {
	c := WriterClock{}
	now := time.Now()
	behind := now.Add(-time.Hour)
	local, skew := c.Observe("b", behind, now)
	assert.Equal(t, behind, local, "first sight: the writer's clock")
	assert.Zero(t, skew)

	now, behind = now.Add(LocationInterval), behind.Add(LocationInterval)
	local, skew = c.Observe("b", behind, now)
	assert.Equal(t, now, local, "a change is seen on the local clock")
	assert.Less(t, skew, -55*time.Minute)

	later := now.Add(4 * LocationInterval)
	local, skew = c.Observe("b", behind, later) // b stopped writing
	assert.Equal(t, now, local)
	assert.Zero(t, skew)
	assert.Greater(t, later.Sub(local), 3*LocationInterval)

	local, skew = c.Observe("a", now.Add(time.Minute), now) // ahead by a minute
	assert.Equal(t, now, local, "first sight in the future: now, so a dead writer ages")
	assert.Zero(t, skew)
	_, skew = c.Observe("a", now.Add(time.Minute+LocationInterval), now.Add(LocationInterval))
	assert.Equal(t, time.Minute, skew)
}
