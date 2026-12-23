package model

import (
	"github.com/h44z/wg-portal/internal"
	"github.com/h44z/wg-portal/internal/domain"
)

type Realm struct {
	Id                  string   `json:"Id"` // empty: the main realm of the interface, its default peer networks
	Name                string   `json:"Name"`
	InterfaceIdentifier string   `json:"InterfaceIdentifier"`
	Subnets             []string `json:"Subnets"`
	Users               []string `json:"Users"` // their new peers get an address of this realm
	Peers               int      `json:"Peers"`
	Free                int      `json:"Free"` // addresses left before the realm gets another subnet
}

// RealmRequest creates or updates a realm. Interface and subnet are only used for a new one.
type RealmRequest struct {
	Name                string   `json:"Name"`
	InterfaceIdentifier string   `json:"InterfaceIdentifier"`
	Subnet              string   `json:"Subnet"` // empty: the next free one
	Users               []string `json:"Users"`
}

func NewRealm(src domain.RealmInfo) Realm {
	users := make([]string, len(src.Users))
	for i, u := range src.Users {
		users[i] = string(u)
	}
	return Realm{
		Id: src.Id, Name: src.Name, InterfaceIdentifier: string(src.InterfaceIdentifier),
		Subnets: internal.SliceString(src.SubnetsStr), Users: users,
		Peers: src.Peers, Free: src.Free,
	}
}
