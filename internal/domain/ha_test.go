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
