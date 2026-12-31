package domain

import "time"

type PeerRequestStatus string

const (
	PeerRequestPending  PeerRequestStatus = "pending"
	PeerRequestApproved PeerRequestStatus = "approved"
	PeerRequestRejected PeerRequestStatus = "rejected"
)

// PeerRequest is a user's request for a new peer, see docs/design/realms.md. The peer is only created on approval.
type PeerRequest struct {
	Id                  string         `gorm:"primaryKey"` // random hex, no auto increment (Galera)
	UserIdentifier      UserIdentifier `gorm:"index"`
	InterfaceIdentifier InterfaceIdentifier
	RealmId             string // empty: the main realm of the interface
	Name                string // display name of the peer
	Purpose             string `gorm:"type:text"`
	CreatedAt           time.Time

	Status         PeerRequestStatus
	DecidedBy      UserIdentifier
	DecidedAt      *time.Time
	Reason         string         `gorm:"type:text"`
	PeerIdentifier PeerIdentifier // of the created peer; it does not follow a later change of the peer's key
}
