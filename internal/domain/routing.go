package domain

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/h44z/wg-portal/pkg/clientapi"
	"github.com/h44z/wg-portal/pkg/routelist"
)

// ExitCandidate is a peer of a server interface that may become the exit node of that interface. An
// interface with at least one candidate is in "exit mode", see docs/documentation/getting-started/routing-policy.md.
type ExitCandidate struct {
	InterfaceIdentifier InterfaceIdentifier `gorm:"primaryKey"`
	PeerIdentifier      PeerIdentifier      `gorm:"primaryKey"`
	Slot                int                 // 1-63, unique across all interfaces: jumpers run wgx<Slot>
	IsDefault           bool                // the interface's default exit
	EgressIp            string              // source IP of the exit's last poll, checked by the HA exit check
	LastPollAt          *time.Time          // the exit's last poll, its global liveness
	CreatedAt           time.Time
}

// Healthy reports whether the exit polled within 3 poll intervals.
func (c ExitCandidate) Healthy(now time.Time) bool {
	return c.LastPollAt != nil && now.Sub(*c.LastPollAt) <= ExitPollFresh
}

const (
	MaxExitSlot        = 63    // also the highest HaNode.MeshIndex
	ExitPortBase       = 51900 // wgx<slot> listens on ExitPortBase + slot
	MeshPortBase       = 51700 // node i gets node j's mesh packets on MeshPortBase + j and sends to MeshPortBase + i
	MeshLocalPortBase  = 51600 // wgm<j> of a disguised link listens here + j, only for its translator
	ExitPollFresh      = 90 * time.Second
	ExitHandshakeFresh = 180 * time.Second // a wgx handshake younger than this makes the exit usable on a jumper
	MeshHandshakeFresh = 180 * time.Second // a wgm link without a younger handshake is down: a working one renews it every 2 min
)

const (
	ExitLinkPrefix = "wgx" // wgx<slot>, one per exit, see docs/design/jumpers.md
	MeshLinkPrefix = "wgm" // wgm<MeshIndex of the other jumper>
	MeshSourceNet  = "169.254.87.0/24"
)

// MeshSourceIp is the source of jumper index's own traffic to peers on other jumpers. The jumpers share the
// interface addresses, so a reply to those would stay on the peer's jumper; the peer's jumper masquerades this
// address to its interface address and routes the replies back over the mesh.
func MeshSourceIp(index int) netip.Addr { return netip.AddrFrom4([4]byte{169, 254, 87, byte(index)}) }

// PolicyLinkNumber returns n if name is exactly prefix<n> with n in 1..MaxExitSlot (no sign, no leading zero): the
// names of the routing policy's exit and mesh links.
func PolicyLinkNumber(prefix, name string) (int, bool) {
	rest, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	return n, err == nil && n >= 1 && n <= MaxExitSlot && strconv.Itoa(n) == rest
}

// IsPolicyLinkName reports whether name is one of the routing policy's exit or mesh link names.
func IsPolicyLinkName(name string) bool {
	_, wgx := PolicyLinkNumber(ExitLinkPrefix, name)
	_, wgm := PolicyLinkNumber(MeshLinkPrefix, name)
	return wgx || wgm
}

// LowestFree returns the lowest number in 1..max that is not used, 0 if all are.
func LowestFree(used map[int]bool, max int) int {
	for i := 1; i <= max; i++ {
		if !used[i] {
			return i
		}
	}
	return 0
}

// ClientState holds the coordinator client API state of a peer, see docs/design/jumpers.md.
type ClientState struct {
	PeerIdentifier  PeerIdentifier `gorm:"primaryKey"`
	Exit            string         // "" = interface default, "none", or an exit candidate peer id
	PreferredJumper string         // "" = any
	Managed         bool           // set at the first poll, never cleared by silence
	LastPollAt      *time.Time
	Version         string         // wgp-client version of the last poll
	ProbePeer       PeerIdentifier // the peer for the transport probes of one of our own hosts, "" = none
}

const ClientExitNone = clientapi.ExitNone

type RoutingListKind = routelist.Kind

const (
	RoutingListBlackhole = routelist.Blackhole
	RoutingListBypass    = routelist.Bypass
	RoutingListDirect    = routelist.Direct // for the clients, the jumpers ignore it
)

// RoutingList is an uploaded list of IPs, CIDRs and domains that are blackholed, bypass the exit node, or leave from
// the client itself.
type RoutingList struct {
	Id         string `gorm:"primaryKey"` // random hex, no auto increment (Galera)
	Name       string
	Kind       RoutingListKind
	Enabled    bool
	Content    string
	EntryCount int
	UpdatedAt  time.Time
	UpdatedBy  string
}

// RoutingSettings is the single-row routing configuration (Id is always 1).
type RoutingSettings struct {
	Id                  int `gorm:"primaryKey"`
	DnsForwarderEnabled bool
	DnsUpstreams        string // comma separated host[:port]
	UpdatedAt           time.Time
}

const RoutingSettingsId = 1

// Policy routing constants, shared by the policy controller and the route manager.
const (
	// ExitRoutingTableBase + link index is the exit table of an interface. wg-portal's own tables are
	// advanced.route_table_offset (default 20000) + link index, far below this range.
	ExitRoutingTableBase  = 0x5700_0000
	exitRoutingTableRange = 1 << 24

	PolicyBypassMark = 0x10000000 // fwmark bit set on bypassed traffic

	// OverlayRoutingTable holds the VPN-internal routes (no ifindex is 0), UnreachableRoutingTable only
	// "unreachable default" (ifindex 1 is lo, never a wgx), see docs/design/jumpers.md.
	OverlayRoutingTable     = ExitRoutingTableBase + 0
	UnreachableRoutingTable = ExitRoutingTableBase + 1

	RulePrefOverlay    = 5100 // lookup overlay
	RulePrefBypass     = 5200 // iif X fwmark bypass lookup main
	RulePrefProbe      = 5210 // iif X from <HA probe peer> lookup main
	RulePrefClientExit = 5215 // iif X from <client> lookup <exit table>, main or unreachable
	RulePrefExit       = 5220 // iif X lookup <exit table of the effective default exit>
)

// Exit targets of PolicyInterface.DefaultExit and PolicyClientExit.Exit; positive values are slots.
const (
	ExitTargetUnreachable = 0  // fail closed
	ExitTargetMain        = -1 // the client's exit is "none"
)

func ExitRoutingTable(linkIndex int) int { return ExitRoutingTableBase + linkIndex }

func IsExitRoutingTable(table int) bool {
	return table >= ExitRoutingTableBase && table < ExitRoutingTableBase+exitRoutingTableRange
}

// PolicySpec is the desired kernel state of the routing policy. A zero spec removes everything.
type PolicySpec struct {
	Interfaces []PolicyInterface
	Block      []netip.Prefix // static blackhole entries
	Bypass     []netip.Prefix // static bypass entries
	// FlushDns lists the kinds whose DNS learned entries must be dropped (domains were removed).
	FlushDns []RoutingListKind
	// Mesh: more than one jumper has a MeshIndex, so the overlay, rule 5100, wgm and FORWARD/NAT apply without
	// exits too.
	Mesh      bool
	MeshIndex int    // of this jumper, 0: none yet (no wgm links)
	MeshKey   string // private key of this jumper's wgm links (<ha.data_dir>/mesh.key)
	MeshLinks []PolicyMeshLink
	// Realms are the isolated parts of the interfaces. VpnNetworks are all networks in the VPN, including those of the
	// realms: what is in no realm is the main one. Both are IPv4 only.
	Realms      []PolicyRealm
	VpnNetworks []netip.Prefix
	// Masquerade are the subnets wg-portal added itself (realms, overflow): no PostUp hook knows them.
	Masquerade []netip.Prefix
}

type PolicyRealm struct {
	Id       string         // of the domain.Realm, part of the ipset name
	Networks []netip.Prefix // its subnets and the networks behind its peers
}

func (s PolicySpec) Enabled() bool { return len(s.Interfaces) > 0 }

// HasOverlay reports whether the overlay table, rule 5100 and the FORWARD/NAT/MSS chains apply.
func (s PolicySpec) HasOverlay() bool { return s.Mesh || s.HasExits() }

func (s PolicySpec) HasExits() bool {
	for _, pi := range s.Interfaces {
		if len(pi.Exits) > 0 {
			return true
		}
	}
	return false
}

type PolicyInterface struct {
	Name         string
	ExitMode     bool           // the interface has exit candidates, so the route manager strips default routes
	V6           bool           // the interface has IPv6, so exit tables get ::/0 too
	ProbeSources []netip.Addr   // HA node probe peer addresses, they never use the exit
	Table        int            // the interface's own routing table (route manager), must not collide
	Addresses    []netip.Prefix // the interface addresses: overlay subnets, the first of a family is the src
	PeerNetworks []netip.Prefix // non-default allowed IPs of non-exit peers outside Addresses: overlay dev Name
	PrivateKey   string         // of the interface, shared by its wgx interfaces
	Exits        []PolicyExit   // a wgx interface each, only exits with a slot
	DefaultExit  int            // rule 5220 target (slot or ExitTarget*), only with exits
	ClientExits  []PolicyClientExit
	// MeshRoutes: addresses and networks of peers located on another jumper, overlay dev wgm<Mesh>. They replace
	// the PeerNetworks route of the same prefix.
	MeshRoutes []PolicyMeshRoute
}

// PolicyMeshLink is the wgm<Index> interface to another jumper.
type PolicyMeshLink struct {
	Index     int    // the other jumper's MeshIndex
	PublicKey string // its MeshPublicKey
	Ip        string // its PublicIp
	Awg       bool   // disguised as AmneziaWG; false: the other jumper is too old for it
}

type PolicyMeshRoute struct {
	Dst  netip.Prefix
	Mesh int // MeshIndex of the jumper the peer is located on
}

type PolicyExit struct {
	Slot         int
	PublicKey    string
	PresharedKey string
	TunnelIps    []netip.Addr // overlay routes dev wgx<Slot>
}

// PolicyClientExit is a rule 5215: a client whose own exit differs from the 5220 target.
type PolicyClientExit struct {
	Source netip.Addr
	Exit   int // slot or ExitTarget*
}

// HasDefaultRoute reports whether a comma separated CIDR list contains 0.0.0.0/0 or ::/0.
func HasDefaultRoute(cidrs string) bool {
	parsed, _ := CidrsFromString(cidrs)
	return ContainsDefaultRoute(parsed)
}

// StripDefaultRoutes returns cidrs without 0.0.0.0/0 and ::/0.
func StripDefaultRoutes(cidrs []Cidr) []Cidr {
	out := make([]Cidr, 0, len(cidrs))
	for _, c := range cidrs {
		if c.NetLength != 0 {
			out = append(out, c)
		}
	}
	return out
}
