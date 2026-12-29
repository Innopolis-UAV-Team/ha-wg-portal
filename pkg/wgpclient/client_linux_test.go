//go:build linux && !android

package wgpclient

import (
	"net/netip"
	"os"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// TestUserspaceTunnel: a wireguard-go interface is configured through wgctrl like a kernel one, and can be removed
// and created again in the same process, as AUTO-HEAL does. Needs root and /dev/net/tun.
func TestUserspaceTunnel(t *testing.T) {
	if _, err := os.Stat("/dev/net/tun"); os.Geteuid() != 0 || err != nil {
		t.Skip("needs root and /dev/net/tun")
	}
	key, _ := wgtypes.GeneratePrivateKey()
	peer, _ := wgtypes.GeneratePrivateKey()
	cfg := &Config{PrivateKey: key.String(), PeerPublicKey: peer.PublicKey().String(),
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")}}
	spec := TunnelSpec{Endpoint: netip.MustParseAddrPort("192.0.2.1:51820"), Mtu: 1380,
		AllowedIps: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}}
	tun := newTunnel(cfg, "wgptest0", true)
	defer tun.Remove()
	for round := range 2 {
		if err := tun.Apply(spec, true); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		if ep, err := tun.Endpoint(); err != nil || ep != spec.Endpoint {
			t.Fatalf("round %d: endpoint %v, %v", round, ep, err)
		}
		wg, _ := wgctrl.New()
		dev, err := wg.Device("wgptest0")
		wg.Close()
		if err != nil || dev.Type != wgtypes.Userspace || dev.PrivateKey != key {
			t.Fatalf("round %d: device %+v, %v", round, dev, err)
		}
		if err := tun.Remove(); err != nil {
			t.Fatalf("round %d: remove: %v", round, err)
		}
		if _, err := os.Stat("/var/run/wireguard/wgptest0.sock"); !os.IsNotExist(err) {
			t.Fatalf("round %d: the socket outlived the device: %v", round, err)
		}
	}
}

func TestRunHooks(t *testing.T) {
	t.Chdir(t.TempDir())
	tun := &linuxTunnel{name: "ia-test", cfg: &Config{}}
	tun.runHooks("PostUp", []string{"echo one >> %i.log", "exit 3", "echo two >> %i.log"}) // a failure goes on
	raw, err := os.ReadFile("ia-test.log")
	if err != nil || string(raw) != "one\ntwo\n" {
		t.Fatalf("hooks wrote %q, %v", raw, err)
	}
}
