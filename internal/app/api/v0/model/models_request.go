package model

import (
	"time"

	"github.com/h44z/wg-portal/internal/domain"
)

type PeerRequest struct {
	Id                  string     `json:"Id"`
	UserIdentifier      string     `json:"UserIdentifier"`
	InterfaceIdentifier string     `json:"InterfaceIdentifier"`
	RealmId             string     `json:"RealmId"` // empty: the main realm of the interface
	Name                string     `json:"Name"`
	Purpose             string     `json:"Purpose"`
	CreatedAt           time.Time  `json:"CreatedAt"`
	Status              string     `json:"Status" enums:"pending,approved,rejected"`
	DecidedBy           string     `json:"DecidedBy"`
	DecidedAt           *time.Time `json:"DecidedAt"`
	Reason              string     `json:"Reason"`         // why it was rejected
	PeerIdentifier      string     `json:"PeerIdentifier"` // the created peer
}

// NewPeerRequestRequest is a user's request for a peer.
type NewPeerRequestRequest struct {
	InterfaceIdentifier string `json:"InterfaceIdentifier"`
	RealmId             string `json:"RealmId"`
	Name                string `json:"Name"`
	Purpose             string `json:"Purpose"`
}

// ApprovePeerRequest says where the peer is created, which may differ from what the user picked.
type ApprovePeerRequest struct {
	InterfaceIdentifier string `json:"InterfaceIdentifier"`
	RealmId             string `json:"RealmId"`
}

type RejectPeerRequest struct {
	Reason string `json:"Reason"`
}

// RequestRealm is a realm that can be picked for a requested peer.
type RequestRealm struct {
	Id                  string `json:"Id"` // empty: the main realm of the interface
	Name                string `json:"Name"`
	InterfaceIdentifier string `json:"InterfaceIdentifier"`
	Own                 bool   `json:"Own"` // the current user is assigned to it
}

func NewPeerRequest(src domain.PeerRequest) PeerRequest {
	return PeerRequest{
		Id: src.Id, UserIdentifier: string(src.UserIdentifier), InterfaceIdentifier: string(src.InterfaceIdentifier),
		RealmId: src.RealmId, Name: src.Name, Purpose: src.Purpose, CreatedAt: src.CreatedAt,
		Status: string(src.Status), DecidedBy: string(src.DecidedBy), DecidedAt: src.DecidedAt, Reason: src.Reason,
		PeerIdentifier: string(src.PeerIdentifier),
	}
}

func NewPeerRequests(src []domain.PeerRequest) []PeerRequest {
	out := make([]PeerRequest, len(src))
	for i, r := range src {
		out[i] = NewPeerRequest(r)
	}
	return out
}
