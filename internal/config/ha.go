package config

import (
	"fmt"
	"net/netip"
	"time"
)

type HaRole string

const (
	HaRoleStandalone   HaRole = "standalone"   // classic single instance, the default
	HaRoleOrchestrator HaRole = "orchestrator" // the coordinator: UI, control plane, client API; never touches WireGuard
	HaRoleNode         HaRole = "node"         // WireGuard server; applies the replicated DB to the kernel
)

// HaConfig configures the high availability setup, see docs/design/ha.md and docs/design/jumpers.md. The keys of
// the removed DNS failover (priority, fail_threshold, min_failover_interval, auto_failover, on_promote, dns) are
// ignored.
type HaConfig struct {
	Role HaRole `yaml:"role"`
	// NodeId identifies this party in the cluster. Defaults to the hostname.
	NodeId string `yaml:"node_id"`
	// PublicIp is the address users (node) or Galera peers (all roles) reach this party on.
	PublicIp string `yaml:"public_ip"`
	// DataDir holds the cluster CA, TLS certificates and generated Galera/wg-portal configs.
	DataDir string `yaml:"data_dir"`

	HeartbeatInterval time.Duration `yaml:"heartbeat_interval"`
	ReconcileInterval time.Duration `yaml:"reconcile_interval"`
	ProbeInterval     time.Duration `yaml:"probe_interval"`
	ProbeTimeout      time.Duration `yaml:"probe_timeout"`
	ProbeUrl          string        `yaml:"probe_url"` // returns the caller IP as plain text, default /api/v1/client/ip
	// HeartbeatTimeout: a node with an older heartbeat is not considered for writing shared statistics.
	HeartbeatTimeout time.Duration `yaml:"heartbeat_timeout"`

	// Node only: used by "wg-portal -ha-init" to join the cluster.
	OrchestratorUrl string `yaml:"orchestrator_url"`
	JoinToken       string `yaml:"join_token"`

	// CoordinatorIps are pinned in managed client configs and returned by the client poll. Default: PublicIp.
	CoordinatorIps []string `yaml:"coordinator_ips"`

	// Orchestrator only: host:port of a resolver (e.g. Pi-hole) that POST /api/v1/client/dns-query relays the DNS
	// over HTTPS queries of registered nodes to. Empty: the endpoint is off.
	DohUpstream string `yaml:"doh_upstream"`

	// Orchestrator only: credentials handed to joining nodes.
	Galera HaGaleraConfig `yaml:"galera"`
}

type HaGaleraConfig struct {
	ClusterName string `yaml:"cluster_name"`
	SstUser     string `yaml:"sst_user"`
	SstPassword string `yaml:"sst_password"`
}

func (h HaConfig) Enabled() bool        { return h.Role == HaRoleOrchestrator || h.Role == HaRoleNode }
func (h HaConfig) IsNode() bool         { return h.Role == HaRoleNode }
func (h HaConfig) IsOrchestrator() bool { return h.Role == HaRoleOrchestrator }

func (h HaConfig) Validate() error {
	for _, ip := range h.CoordinatorIps { // pinned in managed clients' configs, also on a standalone server
		if _, err := netip.ParseAddr(ip); err != nil {
			return fmt.Errorf("ha.coordinator_ips (default: ha.public_ip) must be IP addresses, got %q", ip)
		}
	}
	switch h.Role {
	case "", HaRoleStandalone:
		return nil
	case HaRoleOrchestrator, HaRoleNode:
	default:
		return fmt.Errorf("invalid ha.role %q", h.Role)
	}
	if h.NodeId == "" {
		return fmt.Errorf("ha.node_id must be set")
	}
	if h.Role == HaRoleOrchestrator && h.PublicIp == "" {
		return fmt.Errorf("ha.public_ip must be set on the orchestrator (Galera address of this party)")
	}
	return nil
}
