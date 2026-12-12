package domain

import (
	"slices"
	"time"
)

// HaNode is one WireGuard node of the HA cluster. Rows are replicated to every party.
type HaNode struct {
	NodeId           string `gorm:"primaryKey"`
	PublicIp         string
	Priority         int
	RegisteredAt     time.Time
	LastHeartbeat    *time.Time
	LastProbeAt      *time.Time
	LastProbeOk      bool
	LastProbeResult  string // observed egress IP or the probe error
	ConsecutiveFails int
	MeshIndex        *int   `gorm:"uniqueIndex"` // 1-63, allocated by the node on start; NULL until then
	Version          string // wg-portal version, written with the heartbeat (empty: too old for exits over wgx)
	MeshPublicKey    string // of <ha.data_dir>/mesh.key, written with the heartbeat: the peer key of its wgm links
}

// HaState is the single-row cluster state (Id is always 1).
type HaState struct {
	Id           int `gorm:"primaryKey"`
	ActiveNodeId string
	ChangedAt    time.Time
	ChangedBy    string
	CaCertPem    string `json:"-"`
	CaKeyPem     string `gorm:"serializer:encstr" json:"-"`

	// X25519 keypair of the coordinator client API, see docs/design/jumpers.md
	CoordinatorPublicKey  string
	CoordinatorPrivateKey string `gorm:"serializer:encstr" json:"-"`

	// informational check of the active exit node, through the active node; never triggers a failover
	ExitCheckAt         *time.Time
	ExitCheckOk         bool
	ExitCheckResult     string // observed egress IP or the probe error
	ExitCheckExpectedIp string // EgressIp of the active exit candidate at check time
}

const HaStateId = 1

// HaJoinToken allows a node to register itself. Only the SHA-256 hash of the token is stored.
type HaJoinToken struct {
	Id        string `gorm:"primaryKey"` // short public id, shown in the UI
	TokenHash string `gorm:"uniqueIndex;size:64" json:"-"`
	CreatedBy string
	CreatedAt time.Time
	ExpiresAt time.Time
	UsesLeft  int
}

// HaProbePeer links an interface to the peer the orchestrator uses for health probes.
type HaProbePeer struct {
	InterfaceIdentifier InterfaceIdentifier `gorm:"primaryKey"`
	PeerIdentifier      PeerIdentifier      // node health probe, never routed through the exit
	ExitPeerIdentifier  PeerIdentifier      // exit check probe, routed like a normal peer
}

// ExpectedEgressIp returns the IP a probe through the given node must observe. The node probe skips the
// exit node: an exit host only has a tunnel to the active node, so probes through standbys would never
// pass and failover would deadlock.
func (s HaState) ExpectedEgressIp(node HaNode) string {
	return node.PublicIp
}

// HaPeerSession is a connected peer as seen by the kernel of one HA node. The location loop of each node upserts
// its own rows every LocationInterval and deletes the rest, so stale rows mean the node stopped reporting.
type HaPeerSession struct {
	NodeId           string         `gorm:"primaryKey"`
	PeerIdentifier   PeerIdentifier `gorm:"primaryKey"`
	LastHandshake    *time.Time
	Endpoint         string
	BytesReceived    uint64
	BytesTransmitted uint64
	UpdatedAt        time.Time
}

// LocationInterval is the tick of the location loop, the only HaPeerSession writer (docs/design/jumpers.md).
const LocationInterval = 5 * time.Second

// Fresh reports whether the node refreshed the row within 3 location ticks; rows of dead nodes are not.
func (s HaPeerSession) Fresh() bool {
	return time.Since(s.UpdatedAt) <= 3*LocationInterval
}

// PeerLocations returns the node each peer is located on: the one with the freshest handshake. sessions are the
// fresh rows of all nodes, local this node's own kernel view. Considering local too means a peer whose kernel
// handshake here is newer than the freshest one in the DB counts as local, before the DB catches up. Probe and
// exit peers are never located.
func PeerLocations(sessions, local []HaPeerSession, probePeers, exitPeers map[PeerIdentifier]bool) map[PeerIdentifier]string {
	best := map[PeerIdentifier]HaPeerSession{}
	for _, s := range append(slices.Clone(sessions), local...) {
		if s.LastHandshake == nil || s.LastHandshake.IsZero() || probePeers[s.PeerIdentifier] ||
			exitPeers[s.PeerIdentifier] {
			continue
		}
		b, ok := best[s.PeerIdentifier]
		if !ok || s.LastHandshake.After(*b.LastHandshake) ||
			(s.LastHandshake.Equal(*b.LastHandshake) && s.NodeId < b.NodeId) {
			best[s.PeerIdentifier] = s
		}
	}
	locations := make(map[PeerIdentifier]string, len(best))
	for id, s := range best {
		locations[id] = s.NodeId
	}
	return locations
}

// PeerStatus converts the session, IsConnected follows the handshake.
func (s HaPeerSession) PeerStatus(rekeyTimeout time.Duration) PeerStatus {
	ps := PeerStatus{PeerId: s.PeerIdentifier, UpdatedAt: s.UpdatedAt, LastHandshake: s.LastHandshake,
		Endpoint: s.Endpoint, BytesReceived: s.BytesReceived, BytesTransmitted: s.BytesTransmitted}
	ps.CalcConnected(rekeyTimeout)
	return ps
}
