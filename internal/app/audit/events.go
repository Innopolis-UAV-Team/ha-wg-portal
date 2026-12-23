package audit

import "github.com/h44z/wg-portal/internal/domain"

type AuthEvent struct {
	Username string
	Error    string
}

type InterfaceEvent struct {
	Interface domain.Interface
	Action    string
	Detail    string // only for the action "realm"
}

type PeerEvent struct {
	Peer          domain.Peer
	Action        string
	PreviousOwner domain.UserIdentifier // only for the action "transfer"
}
