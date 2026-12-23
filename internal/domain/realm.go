package domain

import (
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Realm is an isolated part of a server interface, see docs/design/realms.md. A peer is in the realm whose subnets
// contain its address, and in the interface's main realm (its default peer networks) if there is none.
type Realm struct {
	Id                  string `gorm:"primaryKey"` // random hex, no auto increment (Galera)
	Name                string
	InterfaceIdentifier InterfaceIdentifier `gorm:"index"`
	SubnetsStr          string              // comma separated IPv4 subnets, in allocation order; grows when full
	CreatedAt           time.Time
	Users               []UserIdentifier `gorm:"-"` // of RealmUser; their new peers get an address of this realm
}

// RealmInfo is a realm with how full it is. The main realm of an interface has no Id.
type RealmInfo struct {
	Realm
	Peers int // peers in the realm
	Free  int // addresses left in its subnets, before it gets another one
}

// RealmUser assigns a user to a realm.
type RealmUser struct {
	RealmId        string         `gorm:"primaryKey"`
	UserIdentifier UserIdentifier `gorm:"primaryKey"`
}

func (r Realm) Subnets() []Cidr {
	subnets, _ := CidrsFromString(r.SubnetsStr)
	return subnets
}

func (r Realm) Contains(a Cidr) bool {
	return slices.ContainsFunc(r.Subnets(), func(s Cidr) bool { return s.Prefix().Contains(a.Prefix().Addr()) })
}

// the ranges overflow segments may come from
var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("100.64.0.0/10"),
}

// NextFreeSubnet returns the next block of the size of after that follows it, overlaps nothing in taken and is in the
// same private range. It returns false if there is none.
func NextFreeSubnet(after Cidr, taken []netip.Prefix) (Cidr, bool) {
	i := slices.IndexFunc(privateRanges, func(r netip.Prefix) bool { return r.Contains(after.Prefix().Addr()) })
	if i < 0 {
		return Cidr{}, false
	}
	for next := after.NextSubnet(); privateRanges[i].Contains(next.Prefix().Addr()); next = next.NextSubnet() {
		if !slices.ContainsFunc(taken, next.Prefix().Overlaps) {
			return next, true
		}
	}
	return Cidr{}, false
}

// SortAddresses puts the address the clients know as the server's first, whatever order the database returned: the
// one of the first default peer network, then IPv4 in numeric order. Realms add addresses to the interface.
func (i *Interface) SortAddresses() {
	first, _, _ := strings.Cut(i.PeerDefNetworkStr, ",")
	main, err := CidrFromString(strings.TrimSpace(first))
	isMain := func(a Cidr) bool { return err == nil && a.Prefix().Masked().Contains(main.Prefix().Addr()) }
	slices.SortStableFunc(i.Addresses, func(a, b Cidr) int {
		if x, y := isMain(a), isMain(b); x != y {
			if x {
				return -1
			}
			return 1
		}
		return a.Prefix().Addr().Compare(b.Prefix().Addr()) // IPv4 sorts before IPv6
	})
}
