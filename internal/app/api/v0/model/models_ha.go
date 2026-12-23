package model

import (
	"time"

	"github.com/h44z/wg-portal/internal/app/ha"
	"github.com/h44z/wg-portal/internal/domain"
)

type HaNode struct {
	NodeId            string     `json:"NodeId"`
	PublicIp          string     `json:"PublicIp"`
	Endpoint          string     `json:"Endpoint"`          // set by the admin, "" = PublicIp:port
	EffectiveEndpoint string     `json:"EffectiveEndpoint"` // what plain clients get: Endpoint, else PublicIp:port
	TlsHost           string     `json:"TlsHost"`           // set by the admin, "" = the name in Endpoint
	EffectiveTlsHost  string     `json:"EffectiveTlsHost"`  // "" = the node has no tls transport
	ExtraIps          []string   `json:"ExtraIps"`          // its other addresses, for managed clients
	Draining          bool       `json:"Draining"`
	RegisteredAt      time.Time  `json:"RegisteredAt"`
	LastHeartbeat     *time.Time `json:"LastHeartbeat"`
	LastProbeAt       *time.Time `json:"LastProbeAt"`
	LastProbeOk       bool       `json:"LastProbeOk"`
	EnforcesRealms    bool       `json:"EnforcesRealms"` // false: too old, it does not isolate realms
	LastProbeResult   string     `json:"LastProbeResult"`
	ConsecutiveFails  int        `json:"ConsecutiveFails"`
	ConnectedPeers    int        `json:"ConnectedPeers"` // fresh sessions seen by this node, HA probe peers excluded
}

// HaMeshLink is the link between two nodes, which carries the traffic between their clients.
type HaMeshLink struct {
	NodeA         string     `json:"NodeA"`
	NodeB         string     `json:"NodeB"`
	State         string     `json:"State" enums:"up,down,unknown"`
	LastHandshake *time.Time `json:"LastHandshake"`
}

type HaJoinToken struct {
	Id        string    `json:"Id"`
	CreatedBy string    `json:"CreatedBy"`
	CreatedAt time.Time `json:"CreatedAt"`
	ExpiresAt time.Time `json:"ExpiresAt"`
	UsesLeft  int       `json:"UsesLeft"`
}

// HaStatus never contains the cluster CA.
type HaStatus struct {
	Role       string        `json:"Role"`
	Nodes      []HaNode      `json:"Nodes"`
	MeshLinks  []HaMeshLink  `json:"MeshLinks"`
	JoinTokens []HaJoinToken `json:"JoinTokens"`
}

// HaNodeRequest is the body of PUT /ha/nodes/{id}.
type HaNodeRequest struct {
	Endpoint string `json:"Endpoint"` // host:port, "" = PublicIp:port
	// TlsHost is the DNS name of the node's tls transport, "" = the name in Endpoint; omitted = unchanged
	TlsHost *string `json:"TlsHost,omitempty"`
	// ExtraIps are the node's other public addresses, which managed clients try before leaving it; omitted = unchanged
	ExtraIps *[]string `json:"ExtraIps,omitempty"`
	Draining bool      `json:"Draining"`
}

type HaJoinTokenRequest struct {
	ValidHours int `json:"ValidHours"`
	Uses       int `json:"Uses"`
}

type HaJoinTokenResponse struct {
	Token string `json:"Token"`
}

func NewHaStatus(
	role string,
	nodes []ha.StatusNode,
	mesh []domain.MeshLink,
	tokens []domain.HaJoinToken,
	connectedPeers map[string]int,
) HaStatus {
	s := HaStatus{
		Role:       role,
		Nodes:      make([]HaNode, len(nodes)),
		MeshLinks:  make([]HaMeshLink, len(mesh)),
		JoinTokens: make([]HaJoinToken, len(tokens)),
	}
	for i, n := range nodes {
		s.Nodes[i] = HaNode{
			NodeId:            n.NodeId,
			PublicIp:          n.PublicIp,
			Endpoint:          n.Endpoint,
			EffectiveEndpoint: n.EffectiveEndpoint,
			TlsHost:           n.TlsHost,
			EffectiveTlsHost:  n.EffectiveTlsHost,
			ExtraIps:          n.ExtraIps,
			Draining:          n.Draining,
			RegisteredAt:      n.RegisteredAt,
			LastHeartbeat:     n.LastHeartbeat,
			LastProbeAt:       n.LastProbeAt,
			LastProbeOk:       n.LastProbeOk,
			EnforcesRealms:    n.EnforcesRealms(),
			LastProbeResult:   n.LastProbeResult,
			ConsecutiveFails:  n.ConsecutiveFails,
			ConnectedPeers:    connectedPeers[n.NodeId],
		}
	}
	for i, l := range mesh {
		s.MeshLinks[i] = HaMeshLink{NodeA: l.A, NodeB: l.B, State: string(l.State), LastHandshake: l.LastHandshake}
	}
	for i, t := range tokens {
		s.JoinTokens[i] = HaJoinToken{
			Id: t.Id, CreatedBy: t.CreatedBy, CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt, UsesLeft: t.UsesLeft,
		}
	}
	return s
}
