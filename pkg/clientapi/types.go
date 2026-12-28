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

	// every jumper serves GET DownloadPath?bytes=<n> on JumperIp:DownloadPort, inside the VPN, to measure throughput
	DownloadPort = 51999
	DownloadPath = "/download"
	MaxDownload  = 100_000_000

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
	Stats   *Stats `json:",omitempty"` // only from clients whose user shares them
}

// Stats is the connection quality since the previous poll, see docs/design/telemetry.md.
type Stats struct {
	Os        string      // runtime.GOOS
	Links     []LinkStats // what was used in this window: a failover makes it more than one
	AutoMoves []AutoMove  `json:",omitempty"`

	CanProbe bool         `json:",omitempty"` // this client can run transport probes: the coordinator may answer with Probe
	Probes   []ProbeStats `json:",omitempty"`

	SpeedTest *SpeedStats `json:",omitempty"` // set in a report of its own, everything else but Os is ignored then
}

// SpeedStats is the result of a speed test the user ran.
type SpeedStats struct {
	Jumper    string
	Transport string
	Bps       float64 // download, bits per second
}

// ProbeStats is one test session of one of our own hosts.
type ProbeStats struct {
	Jumper      string
	Transport   string
	Failed      bool      `json:",omitempty"` // no connection within 15 s; nothing else is set
	ConnectMs   float64   `json:",omitempty"` // the WireGuard handshake and a TCP connect
	RttMs       []float64 `json:",omitempty"` // TCP connects through the tunnel
	DownloadBps float64   `json:",omitempty"` // bits per second; 0 = the download broke off
}

// Probe is the peer for the test sessions of one of our own hosts.
type Probe struct {
	PrivateKey   string
	PresharedKey string
	Address      string
}

// LinkStats is the quality of one jumper over one transport. Samples are raw: the server feeds them into histograms,
// as percentiles of several clients cannot be combined.
type LinkStats struct {
	Jumper         string
	Transport      string
	RttMs          []float64 `json:",omitempty"` // the answered health pings, through the tunnel
	PingsSent      int       // while the session was up
	PingsLost      int
	ControlMs      float64        `json:",omitempty"` // a TCP connect to the jumper beside the tunnel; 0 = not measured
	ControlFailed  bool           `json:",omitempty"`
	Connects       int            `json:",omitempty"` // new sessions that came up
	ConnectsFailed int            `json:",omitempty"` // new sessions that never answered a ping before the client moved on
	Sessions       []SessionStats `json:",omitempty"` // that ended in this window
	PeakRxBps      float64        `json:",omitempty"` // bits per second, between two pings; 0 = hardly any traffic
	PeakTxBps      float64        `json:",omitempty"`
}

const (
	SessionPing   = "ping"   // the jumper stopped answering
	SessionSwitch = "switch" // the client left a working one: the user's choice, draining, the night return
)

type SessionStats struct {
	Seconds float64
	Bytes   float64
	Reason  string // Session*
}

// AutoMove is the auto strategy giving up a transport after every jumper failed over it.
type AutoMove struct {
	From, To string
}

// SetExitRequest is the body of PUT /api/v1/client/exit.
type SetExitRequest struct {
	Exit string // "" = interface default, ExitNone, or an exit peer id
}

// SetJumperRequest is the body of PUT /api/v1/client/jumper.
type SetJumperRequest struct {
	Jumper string // "" = any, or a node id
}

// DirectRules answers GET /api/v1/client/direct, see docs/design/client-routing.md.
type DirectRules struct {
	Domains   []string // these and their subdomains leave from the client itself, beside the tunnel
	Prefixes  []string // likewise
	Blackhole []string // networks that never do, whatever the user sets; blackholed domains do not resolve at all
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
	DirectRules     string   // hash of the DirectRules, which the client fetches when it changes; "" = an old coordinator
	Probe           *Probe   `json:",omitempty"` // only for our own hosts (statistics.own_hosts) that can probe
}
