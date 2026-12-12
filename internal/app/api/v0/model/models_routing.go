package model

import (
	"strings"
	"time"

	"github.com/h44z/wg-portal/internal/app/routing"
	"github.com/h44z/wg-portal/internal/domain"
)

type RoutingExitCandidate struct {
	PeerIdentifier string     `json:"PeerIdentifier"`
	DisplayName    string     `json:"DisplayName"`
	Slot           int        `json:"Slot"`
	IsDefault      bool       `json:"IsDefault"`
	EgressIp       string     `json:"EgressIp"` // reported by the exit's poll
	LastPollAt     *time.Time `json:"LastPollAt"`
	Healthy        bool       `json:"Healthy"`
	Problem        string     `json:"Problem"` // the admission check fails
}

type RoutingExitInterface struct {
	InterfaceIdentifier  string                 `json:"InterfaceIdentifier"`
	ActivePeerIdentifier string                 `json:"ActivePeerIdentifier"` // the default exit, empty: none
	Candidates           []RoutingExitCandidate `json:"Candidates"`
	// Detected: peers with 0.0.0.0/0 or ::/0 that are no candidates
	Detected []RoutingExitCandidate `json:"Detected"`
}

type RoutingExitCandidateRequest struct {
	PeerIdentifier string `json:"PeerIdentifier"`
}

type RoutingActiveExitRequest struct {
	PeerIdentifier string `json:"PeerIdentifier"` // the default exit, empty: none
}

type RoutingClient struct {
	PeerIdentifier      string     `json:"PeerIdentifier"`
	DisplayName         string     `json:"DisplayName"`
	InterfaceIdentifier string     `json:"InterfaceIdentifier"`
	Exit                string     `json:"Exit"` // "" = interface default, "none", or an exit peer id
	Managed             bool       `json:"Managed"`
	LastPollAt          *time.Time `json:"LastPollAt"`
	Version             string     `json:"Version"`
}

type RoutingClientExitRequest struct {
	Exit string `json:"Exit"` // "" = interface default, "none", or an exit peer id
}

type RoutingList struct {
	Id         string    `json:"Id"`
	Name       string    `json:"Name"`
	Kind       string    `json:"Kind"` // blackhole or bypass
	Enabled    bool      `json:"Enabled"`
	Content    string    `json:"Content,omitempty"` // only in GET /routing/lists/{id}
	EntryCount int       `json:"EntryCount"`
	UpdatedAt  time.Time `json:"UpdatedAt"`
	UpdatedBy  string    `json:"UpdatedBy"`
}

type RoutingListRequest struct {
	Name    string  `json:"Name"`
	Kind    string  `json:"Kind"`
	Enabled bool    `json:"Enabled"`
	Content *string `json:"Content"` // omitted or null on PUT: keep the current content
}

type RoutingSettings struct {
	DnsForwarderEnabled bool     `json:"DnsForwarderEnabled"`
	DnsUpstreams        []string `json:"DnsUpstreams"`
}

func NewRoutingExitInterface(e routing.ExitInfo) RoutingExitInterface {
	out := RoutingExitInterface{
		InterfaceIdentifier:  string(e.InterfaceIdentifier),
		ActivePeerIdentifier: string(e.ActivePeerIdentifier),
		Candidates:           make([]RoutingExitCandidate, len(e.Candidates)),
		Detected:             make([]RoutingExitCandidate, len(e.Detected)),
	}
	for i, c := range e.Candidates {
		out.Candidates[i] = RoutingExitCandidate{PeerIdentifier: string(c.PeerIdentifier), DisplayName: c.DisplayName,
			Slot: c.Slot, IsDefault: c.IsDefault, EgressIp: c.EgressIp, LastPollAt: c.LastPollAt, Healthy: c.Healthy,
			Problem: c.Problem}
	}
	for i, c := range e.Detected {
		out.Detected[i] = RoutingExitCandidate{PeerIdentifier: string(c.PeerIdentifier), DisplayName: c.DisplayName}
	}
	return out
}

func NewRoutingClient(c routing.ClientInfo) RoutingClient {
	return RoutingClient{PeerIdentifier: string(c.PeerIdentifier), DisplayName: c.DisplayName,
		InterfaceIdentifier: string(c.InterfaceIdentifier), Exit: c.Exit, Managed: c.Managed,
		LastPollAt: c.LastPollAt, Version: c.Version}
}

func NewRoutingList(l domain.RoutingList) RoutingList {
	return RoutingList{Id: l.Id, Name: l.Name, Kind: string(l.Kind), Enabled: l.Enabled, Content: l.Content,
		EntryCount: l.EntryCount, UpdatedAt: l.UpdatedAt, UpdatedBy: l.UpdatedBy}
}

func NewRoutingSettings(s domain.RoutingSettings) RoutingSettings {
	upstreams := []string{}
	for _, u := range strings.Split(s.DnsUpstreams, ",") {
		if u = strings.TrimSpace(u); u != "" {
			upstreams = append(upstreams, u)
		}
	}
	return RoutingSettings{DnsForwarderEnabled: s.DnsForwarderEnabled, DnsUpstreams: upstreams}
}
