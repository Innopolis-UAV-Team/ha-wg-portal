package domain

import (
	"net"
	"regexp"
	"slices"
	"strconv"
	"time"
)

// HaNode is one WireGuard node of the HA cluster. Rows are replicated to every party.
type HaNode struct {
	NodeId           string `gorm:"primaryKey"`
	PublicIp         string
	Priority         int // unused since all jumpers are active; kept for old binaries during the upgrade
	RegisteredAt     time.Time
	LastHeartbeat    *time.Time
	RealmsEnforcedAt *time.Time // equals LastHeartbeat if the node isolates realms, see EnforcesRealms
	LastProbeAt      *time.Time
	LastProbeOk      bool
	LastProbeResult  string // observed egress IP or the probe error
	ConsecutiveFails int
	MeshIndex        *int   `gorm:"uniqueIndex"` // 1-63, allocated by the node on start; NULL until then
	Version          string // wg-portal version, written with the heartbeat (empty: too old for exits over wgx)
	MeshPublicKey    string // of <ha.data_dir>/mesh.key, written with the heartbeat: the peer key of its wgm links
	// MeshHandshakes are the last handshakes of the node's wgm links by the other node's MeshIndex, written with the
	// heartbeat. MeshReportedAt equals LastHeartbeat if they are current, see EnforcesRealms.
	MeshHandshakes map[int]time.Time `gorm:"serializer:json"`
	MeshReportedAt *time.Time
	Endpoint       string // host:port for plain clients' configs, set by the admin; "" = PublicIp:<port>
	Draining       bool   // keeps serving, but managed clients move away and pick it last (decommissioning)
	TlsHost        string // DNS name of the tls transport, set by the admin; "" = the name in Endpoint, if it is one
	// ExtraIps are the node's other public addresses (a second interface), set by the admin: managed clients try
	// them before they leave the node. Exits, the mesh and the probes use PublicIp only.
	ExtraIps []string `gorm:"serializer:json"`
}

// EnforcesRealms is false if the node runs a version that lets everything between realms through. Such a version only
// updates LastHeartbeat, so this also notices a node that was rolled back.
func (n HaNode) EnforcesRealms() bool {
	return n.RealmsEnforcedAt != nil && n.LastHeartbeat != nil && n.RealmsEnforcedAt.Equal(*n.LastHeartbeat)
}

// DisguisesMesh is false if the node only speaks plain WireGuard on its mesh links.
func (n HaNode) DisguisesMesh() bool { return n.EnforcesRealms() } // both came with the same version

// MeshLinkState is the state of the link between two nodes.
type MeshLinkState string

const (
	MeshLinkUp      MeshLinkState = "up"
	MeshLinkDown    MeshLinkState = "down"
	MeshLinkUnknown MeshLinkState = "unknown" // neither node reports it: both are dead or too old
)

// MeshLink is the wgm link between nodes A and B.
type MeshLink struct {
	A, B          string
	State         MeshLinkState
	LastHandshake *time.Time // the newest one either node saw, nil = none
}

// MeshLinks returns the links between all nodes that take part in the mesh. A link is down as soon as one end says so:
// if packets pass in one direction only, just one of them completes the handshake. Reports of nodes whose heartbeat is
// older than timeout do not count.
func MeshLinks(nodes []HaNode, now time.Time, timeout time.Duration) []MeshLink {
	var links []MeshLink
	for i, a := range nodes {
		for _, b := range nodes[i+1:] {
			if a.MeshIndex == nil || b.MeshIndex == nil || a.MeshPublicKey == "" || b.MeshPublicKey == "" {
				continue
			}
			l := MeshLink{A: a.NodeId, B: b.NodeId, State: MeshLinkUnknown}
			for _, end := range []struct{ self, other HaNode }{{a, b}, {b, a}} {
				seen := end.self.LastHeartbeat
				if seen == nil || now.Sub(*seen) > timeout || end.self.MeshReportedAt == nil ||
					!end.self.MeshReportedAt.Equal(*seen) {
					continue
				}
				handshake := end.self.MeshHandshakes[*end.other.MeshIndex] // zero: never, or no such interface
				if !handshake.IsZero() && (l.LastHandshake == nil || handshake.After(*l.LastHandshake)) {
					l.LastHandshake = &handshake
				}
				if seen.Sub(handshake) > MeshHandshakeFresh { // both from the clock of that node
					l.State = MeshLinkDown
				} else if l.State == MeshLinkUnknown {
					l.State = MeshLinkUp
				}
			}
			links = append(links, l)
		}
	}
	return links
}

// ClusterHealth is what the metrics export about the cluster itself.
type ClusterHealth struct {
	Nodes []NodeHealth
	Links []MeshLink
}

type NodeHealth struct {
	HaNode
	Up             bool // its heartbeat is current
	ConnectedPeers int  // without the probes
}

// EffectiveEndpoint returns Endpoint, or PublicIp:port when the admin set none.
func (n HaNode) EffectiveEndpoint(port int) string {
	if n.Endpoint != "" {
		return n.Endpoint
	}
	return net.JoinHostPort(n.PublicIp, strconv.Itoa(port))
}

// EffectiveTlsHost returns TlsHost, or the host of Endpoint if that is a DNS name, else "".
func (n HaNode) EffectiveTlsHost() string {
	if n.TlsHost != "" {
		return n.TlsHost
	}
	if host, _, err := net.SplitHostPort(n.Endpoint); err == nil && IsDnsName(host) {
		return host
	}
	return ""
}

var dnsName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$`) // no IP: those end in a digit group

// IsDnsName reports whether s is a full lower-case DNS name, such as www.example.com.
func IsDnsName(s string) bool { return len(s) <= 253 && dnsName.MatchString(s) }

// StatsLeader returns the lowest node id among the nodes with a heartbeat younger than timeout, "" if none. It
// writes the statistics of peers located nowhere and the interface statuses.
func StatsLeader(nodes []HaNode, now time.Time, timeout time.Duration) string {
	leader := ""
	for _, n := range nodes {
		if n.LastHeartbeat != nil && now.Sub(*n.LastHeartbeat) < timeout && (leader == "" || n.NodeId < leader) {
			leader = n.NodeId
		}
	}
	return leader
}

// HaState is the single-row cluster state (Id is always 1). The columns of the removed DNS failover (active_node_id,
// changed_at, changed_by, exit_check_*) stay in old databases, unused; old nodes read a frozen active_node_id
// during the upgrade.
type HaState struct {
	Id        int    `gorm:"primaryKey"`
	CaCertPem string `json:"-"`
	CaKeyPem  string `gorm:"serializer:encstr" json:"-"`

	// X25519 keypair of the coordinator client API, see docs/design/jumpers.md
	CoordinatorPublicKey  string
	CoordinatorPrivateKey string `gorm:"serializer:encstr" json:"-"`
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
	ExitPeerIdentifier  PeerIdentifier      // the removed exit check's probe peer; the coordinator deletes it
}

// HaPeerSession is a connected peer as seen by the kernel of one HA node. The location loop of each node upserts
// its own rows every LocationInterval and deletes the rest, so stale rows mean the node stopped reporting.
type HaPeerSession struct {
	NodeId           string         `gorm:"primaryKey"`
	PeerIdentifier   PeerIdentifier `gorm:"primaryKey"`
	LastHandshake    *time.Time
	Endpoint         string // the client's real address, also behind a transport
	Transport        string // how the client connects (clientapi.Transport*), "" = unknown: the node restarted
	BytesReceived    uint64
	BytesTransmitted uint64
	UpdatedAt        time.Time
}

// LocationInterval is the tick of the location loop, the only HaPeerSession writer (docs/design/jumpers.md).
const LocationInterval = 5 * time.Second

// MaxClockSkew is the clock offset of another node above which the location loop warns: freshness does not depend
// on the node clocks (WriterClock), but comparing the handshake times of different nodes does.
const MaxClockSkew = 5 * time.Second

// WriterClock moves the timestamps other nodes write (heartbeats, session UpdatedAt) to the local clock: it remembers
// when this node saw each writer's newest timestamp change. Freshness then does not depend on the writers' clocks;
// a DB clock would not help, every node reads its local Galera member. Not safe for concurrent use.
type WriterClock map[string]writerSeen

type writerSeen struct{ value, changed, checked time.Time }

// Observe returns the local time the writer's newest timestamp value was written: when this node first saw it
// change, on first sight value itself (at most now). skew is the writer's clock offset (> 0: ahead) the change proves, else 0.
func (c WriterClock) Observe(writer string, value, now time.Time) (local time.Time, skew time.Duration) {
	s, ok := c[writer]
	switch {
	case !ok:
		s = writerSeen{value: value, changed: value}
		if value.After(now) { // a dead writer whose clock is ahead must age too
			s.changed = now
		}
	case !value.Equal(s.value):
		// written after the previous check and at the latest now, on the local clock
		if d := value.Sub(now); d > 0 {
			skew = d
		} else if d := value.Sub(s.checked); d < 0 {
			skew = d
		}
		s.value, s.changed = value, now
	}
	s.checked = now
	c[writer] = s
	return s.changed, skew
}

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
		Endpoint: s.Endpoint, Transport: s.Transport, BytesReceived: s.BytesReceived, BytesTransmitted: s.BytesTransmitted}
	ps.CalcConnected(rekeyTimeout)
	return ps
}
