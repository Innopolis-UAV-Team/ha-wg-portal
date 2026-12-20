package clientapi

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

const (
	ModeClient = "client"
	ModeExit   = "exit"

	ExitNone = "none" // PollResponse.AssignedExit and SetExitRequest.Exit: no exit, split tunnel

	// transports (strategies against DPI), see docs/design/transports.md
	TransportPlain = "plain" // WireGuard as it is, always offered
	TransportAwg   = "awg"   // AmneziaWG
	TransportTls   = "tls"   // WebSocket over TLS
	TransportAuto  = "auto"  // a strategy, no transport: plain, awg, tls in turn, the next after every jumper failed

	TlsPort = 443 // of the tls transport: the certificates need it, and a web site is nowhere else
)

// Transport is a listener every jumper runs for the interface besides plain WireGuard.
type Transport struct {
	Kind string
	Port int
	Path string            `json:",omitempty"` // tls: the secret path
	Awg  map[string]string `json:",omitempty"` // awg: the profile, the lines of an AmneziaWG config
}

// String is the value of a "# wgp-transport" config line, which ParseTransport reads: the kind, the port, then the
// path or the profile.
func (t Transport) String() string {
	parts := []string{t.Kind, strconv.Itoa(t.Port)}
	if t.Path != "" {
		parts = append(parts, t.Path)
	}
	for _, k := range slices.Sorted(maps.Keys(t.Awg)) {
		parts = append(parts, k+"="+t.Awg[k])
	}
	return strings.Join(parts, " ")
}

func ParseTransport(s string) (Transport, error) {
	f := strings.Fields(s)
	if len(f) < 2 {
		return Transport{}, fmt.Errorf("transport %q: want <kind> <port> ...", s)
	}
	port, err := strconv.ParseUint(f[1], 10, 16)
	if err != nil || port == 0 {
		return Transport{}, fmt.Errorf("transport %q: invalid port", s)
	}
	t := Transport{Kind: f[0], Port: int(port)}
	for _, opt := range f[2:] {
		if strings.HasPrefix(opt, "/") {
			t.Path = opt
		} else if k, v, ok := strings.Cut(opt, "="); ok {
			if t.Awg == nil {
				t.Awg = map[string]string{}
			}
			t.Awg[k] = v
		}
	}
	return t, nil
}

type Jumper struct {
	NodeId    string
	MeshIndex int // 1-63, names the exit's wgpj<MeshIndex>; 0: not allocated yet
	Ip        string
	ExtraIps  []string `json:",omitempty"` // its other addresses, tried in turn when Ip does not answer
	Port      int      // the port clients connect to
	Healthy   bool     // the coordinator's last probe through this jumper succeeded
	Draining  bool     // being decommissioned: still serves, but managed clients move away and pick it last
	TlsHost   string   // the DNS name of its tls transport, "" = it has none
}

type Exit struct {
	PeerId    string
	Name      string
	TunnelIp  string
	Healthy   bool   // the exit polled within 3 poll intervals
	IsDefault bool   // the interface's default exit, used by clients whose AssignedExit is ""
	EgressIp  string // the public address its traffic leaves from (the source of its last poll); "" before
}

// KeyResponse answers GET /api/v1/client/key: what a plain config needs to become a managed one.
type KeyResponse struct {
	Key string   // the coordinator's X25519 public key, base64
	Ips []string // ha.coordinator_ips: addresses the client pins for the coordinator's host name
}

// PollRequest is the body of POST /api/v1/client/poll.
type PollRequest struct {
	Version string
}

// SetExitRequest is the body of PUT /api/v1/client/exit.
type SetExitRequest struct {
	Exit string // "" = interface default, ExitNone, or an exit peer id
}

// SetJumperRequest is the body of PUT /api/v1/client/jumper.
type SetJumperRequest struct {
	Jumper string // "" = any, or a node id
}

// PollResponse answers the poll and a set exit or jumper.
type PollResponse struct {
	Mode            string // ModeExit if the peer is an exit candidate, else ModeClient
	Jumpers         []Jumper
	Transports      []Transport // what the jumpers offer besides plain WireGuard
	Exits           []Exit
	AssignedExit    string // "" = interface default, ExitNone, or an exit peer id
	PreferredJumper string // "" = any
	Mtu             int
	JumperIp        string // first address of the server interface
	CoordinatorIps  []string
	Subnets         []string // the server interface's networks
	ExitPort        int      // exit mode: the jumpers' wgx port (51900 + slot), 0 until a slot is allocated
	TunnelIp        string   // exit mode: the exit's own tunnel address
}
