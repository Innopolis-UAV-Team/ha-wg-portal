package domain

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNextFreeSubnet(t *testing.T) {
	next := func(after string, taken ...string) string {
		c, err := CidrFromString(after)
		require.NoError(t, err)
		var prefixes []netip.Prefix
		for _, s := range taken {
			prefixes = append(prefixes, netip.MustParsePrefix(s))
		}
		if n, ok := NextFreeSubnet(c, prefixes); ok {
			return n.String()
		}
		return ""
	}
	assert.Equal(t, "10.69.1.0/24", next("10.69.0.0/24"))
	assert.Equal(t, "10.69.3.0/24", next("10.69.0.0/24", "10.69.1.7/32", "10.69.2.0/24"))
	assert.Equal(t, "192.168.255.0/24", next("192.168.254.0/24"))
	assert.Equal(t, "", next("192.168.255.0/24"), "stays in the private range")
	assert.Equal(t, "", next("8.8.8.0/24"), "never a public subnet")
}

func TestSortAddresses(t *testing.T) {
	addresses, err := CidrsFromString("fd00::1/64,10.9.0.1/24,10.11.0.1/24,10.10.0.1/24")
	require.NoError(t, err)
	i := Interface{PeerDefNetworkStr: "10.10.0.0/24, 10.9.0.0/24", Addresses: addresses}
	i.SortAddresses()
	assert.Equal(t, "10.10.0.1/24,10.9.0.1/24,10.11.0.1/24,fd00::1/64", CidrsToString(i.Addresses))
}
