//go:build windows

package wgpclient

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTunnelConf(t *testing.T) {
	cfg := &Config{PrivateKey: "priv=", Addresses: []netip.Prefix{netip.MustParsePrefix("10.11.12.5/32")},
		Dns: []string{"10.11.12.1", "lab.test"}, PeerPublicKey: "pub=", PeerPresharedKey: "psk="}
	s := TunnelSpec{Endpoint: epB, Mtu: 1380, AllowedIps: []netip.Prefix{netip.MustParsePrefix("10.11.12.0/24"),
		netip.MustParsePrefix("::/0")}}

	assert.Equal(t, `[Interface]
PrivateKey = priv=
Address = 10.11.12.5/32
DNS = 10.11.12.1, lab.test
MTU = 1380

[Peer]
PublicKey = pub=
PresharedKey = psk=
Endpoint = 192.168.77.12:51820
AllowedIPs = 10.11.12.0/24, ::/1, 8000::/1
PersistentKeepalive = 25
`, tunnelConf(cfg, s), "a /0 as two halves: no kill switch, the coordinator poll stays direct")
}

// A jumper switch changes only the endpoint: done in place with a new session (deviceConfig), no reinstall. Allowed
// IPs and MTU are applied by the tunnel service at its start only.
func TestNeedsInstall(t *testing.T) {
	s := TunnelSpec{Endpoint: epA, Mtu: 1420, AllowedIps: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1")}}
	moved := s
	moved.Endpoint = epB
	assert.True(t, needsInstall(nil, s))
	assert.False(t, needsInstall(&s, moved))
	mtu := s
	mtu.Mtu = 1380
	assert.True(t, needsInstall(&s, mtu))
	split := s
	split.AllowedIps = []netip.Prefix{netip.MustParsePrefix("10.11.12.0/24")}
	assert.True(t, needsInstall(&s, split))
}
