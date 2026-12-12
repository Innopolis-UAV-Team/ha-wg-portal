//go:build linux

package wgpclient

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// A jumper switch must leave nothing of the old session: the peer is replaced (its keys are gone) and the listen
// port moves, so the old jumper can neither roam us back with a stale packet nor reach us with a handshake.
func TestDeviceConfigNewSession(t *testing.T) {
	priv, _ := wgtypes.GeneratePrivateKey()
	peer, _ := wgtypes.GeneratePrivateKey()
	cfg := &Config{PrivateKey: priv.String(), PeerPublicKey: peer.PublicKey().String(), PeerKeepalive: "15"}
	s := tunnelSpec{Endpoint: epB, AllowedIps: []netip.Prefix{netip.MustParsePrefix("10.11.12.0/24")}, Mtu: 1380}

	c, err := deviceConfig(cfg, s, true)
	require.NoError(t, err)
	assert.True(t, c.ReplacePeers)
	require.NotNil(t, c.ListenPort)
	assert.Equal(t, 0, *c.ListenPort, "0: the kernel binds a new random port")
	require.Len(t, c.Peers, 1)
	assert.Equal(t, epB.String(), c.Peers[0].Endpoint.String())
	assert.Equal(t, "15s", c.Peers[0].PersistentKeepaliveInterval.String())

	c, err = deviceConfig(cfg, s, false)
	require.NoError(t, err)
	assert.False(t, c.ReplacePeers, "a routine update keeps the session")
	assert.Nil(t, c.ListenPort)
}
