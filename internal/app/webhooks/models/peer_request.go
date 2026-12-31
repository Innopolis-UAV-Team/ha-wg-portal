package models

import (
	"time"

	"github.com/h44z/wg-portal/internal/domain"
)

// PeerRequest represents a request for a new peer. For details about the fields, see the domain.PeerRequest struct.
type PeerRequest struct {
	Id                  string     `json:"Id"`
	UserIdentifier      string     `json:"UserIdentifier"`
	InterfaceIdentifier string     `json:"InterfaceIdentifier"`
	RealmId             string     `json:"RealmId"`
	Name                string     `json:"Name"`
	Purpose             string     `json:"Purpose"`
	CreatedAt           time.Time  `json:"CreatedAt"`
	Status              string     `json:"Status"`
	DecidedBy           string     `json:"DecidedBy,omitempty"`
	DecidedAt           *time.Time `json:"DecidedAt,omitempty"`
	Reason              string     `json:"Reason,omitempty"`
	PeerIdentifier      string     `json:"PeerIdentifier,omitempty"`
}

// NewPeerRequest creates a new PeerRequest model from a domain.PeerRequest.
func NewPeerRequest(src domain.PeerRequest) PeerRequest {
	return PeerRequest{
		Id:                  src.Id,
		UserIdentifier:      string(src.UserIdentifier),
		InterfaceIdentifier: string(src.InterfaceIdentifier),
		RealmId:             src.RealmId,
		Name:                src.Name,
		Purpose:             src.Purpose,
		CreatedAt:           src.CreatedAt,
		Status:              string(src.Status),
		DecidedBy:           string(src.DecidedBy),
		DecidedAt:           src.DecidedAt,
		Reason:              src.Reason,
		PeerIdentifier:      string(src.PeerIdentifier),
	}
}
