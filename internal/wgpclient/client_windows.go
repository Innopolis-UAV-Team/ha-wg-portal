//go:build windows

package wgpclient

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.zx2c4.com/wireguard/wgctrl"
)

// Client mode on Windows: WireGuard for Windows runs wgp0 as its tunnel service (WireGuardNT) from wgp0.conf, which
// this client writes next to its state. The tunnel service sets the addresses, the allowed IPs as routes and DNS.
// A change of the allowed IPs or the MTU reinstalls it: a short blip, and a new adapter is a new session on a new
// port. A jumper switch is done in place through the driver (wgctrl), as on Linux: the peer replaced and a new
// listen port.
//
// Debugging: wg.exe show wgp0; Get-NetRoute -InterfaceAlias wgp0; Get-DnsClientServerAddress -InterfaceAlias wgp0;
// %ProgramData%\wgp-client\wgp-client.log; the tunnel service's own log: wireguard.exe /dumplog.

const wireguardTimeout = time.Minute // wireguard.exe /installtunnelservice waits for the old service's removal

type windowsTunnel struct {
	cfg  *Config
	last *tunnelSpec // what wgp0 runs with; nil: install the tunnel service
}

func newTunnel(cfg *Config) tunnel { return &windowsTunnel{cfg: cfg} }

func (t *windowsTunnel) apply(s tunnelSpec, newSession bool) error {
	if !deviceUp() {
		t.last = nil // removed, its service stopped, or never installed
	}
	if t.last != nil && !newSession && reflect.DeepEqual(*t.last, s) {
		return nil
	}
	if needsInstall(t.last, s) {
		return t.install(s)
	}
	devCfg, err := deviceConfig(t.cfg, s, true) // only the endpoint changed, which is always a jumper switch
	if err != nil {
		return err
	}
	wg, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("wgctrl: %w", err)
	}
	defer wg.Close()
	if err := wg.ConfigureDevice(tunnelName, devCfg); err != nil {
		return fmt.Errorf("configure %s: %w", tunnelName, err)
	}
	t.last = &s
	return nil
}

// needsInstall: the tunnel service applies the routes (allowed IPs) and the MTU only when it starts.
func needsInstall(last *tunnelSpec, s tunnelSpec) bool {
	return last == nil || last.Mtu != s.Mtu || !slices.Equal(last.AllowedIps, s.AllowedIps)
}

func (t *windowsTunnel) install(s tunnelSpec) error {
	t.last = nil
	if _, err := deviceConfig(t.cfg, s, true); err != nil { // the keys, with a clear error
		return err
	}
	dir := filepath.Dir(StatePath())
	if err := SecureDir(dir); err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	path := filepath.Join(dir, tunnelName+".conf")
	if err := os.WriteFile(path, []byte(tunnelConf(t.cfg, s)), 0o600); err != nil {
		return err
	}
	if tunnelServiceExists() {
		if err := wireguard("/uninstalltunnelservice", tunnelName); err != nil {
			return err
		}
	}
	if err := wireguard("/installtunnelservice", path); err != nil {
		return err
	}
	t.last = &s
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second / 2) {
		if deviceUp() {
			slog.Info("installed the tunnel service of "+tunnelName, "endpoint", s.Endpoint, "mtu", s.Mtu,
				"allowedIps", len(s.AllowedIps))
			return nil
		}
	}
	return fmt.Errorf("%s did not come up within 15 s, see wireguard.exe /dumplog", tunnelName)
}

// tunnelConf is wgp0.conf for the tunnel service. A /0 is written as its two halves: WireGuard for Windows turns
// on its kill switch for a peer with a /0, which would block the direct poll to the coordinator and the LAN.
func tunnelConf(cfg *Config, s tunnelSpec) string {
	join := func(ps []netip.Prefix) string {
		out := make([]string, 0, len(ps))
		for _, p := range ps {
			if p.Bits() == 0 {
				upper := netip.AddrFrom4([4]byte{128})
				if p.Addr().Is6() {
					upper = netip.AddrFrom16([16]byte{128})
				}
				out = append(out, netip.PrefixFrom(p.Addr(), 1).String(), netip.PrefixFrom(upper, 1).String())
				continue
			}
			out = append(out, p.String())
		}
		return strings.Join(out, ", ")
	}
	ka := int(keepalive / time.Second)
	if n, err := strconv.Atoi(cfg.PeerKeepalive); err == nil && n > 0 {
		ka = n
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\n", cfg.PrivateKey)
	if len(cfg.Addresses) > 0 {
		fmt.Fprintf(&b, "Address = %s\n", join(cfg.Addresses))
	}
	if len(cfg.Dns) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(cfg.Dns, ", "))
	}
	fmt.Fprintf(&b, "MTU = %d\n\n[Peer]\nPublicKey = %s\n", s.Mtu, cfg.PeerPublicKey)
	if cfg.PeerPresharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", cfg.PeerPresharedKey)
	}
	fmt.Fprintf(&b, "Endpoint = %s\n", s.Endpoint)
	if len(s.AllowedIps) > 0 {
		fmt.Fprintf(&b, "AllowedIPs = %s\n", join(s.AllowedIps))
	}
	fmt.Fprintf(&b, "PersistentKeepalive = %d\n", ka)
	return b.String()
}

// wireguard runs WireGuard for Windows' wireguard.exe. It writes its errors to our stderr pipe, not a message box.
func wireguard(args ...string) error {
	exe := filepath.Join(os.Getenv("ProgramFiles"), "WireGuard", "wireguard.exe")
	ctx, cancel := context.WithTimeout(context.Background(), wireguardTimeout)
	defer cancel()
	if out, err := exec.CommandContext(ctx, exe, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %w: %s", exe, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func tunnelServiceExists() bool {
	m, err := mgr.Connect()
	if err != nil {
		return true // let wireguard.exe report it
	}
	defer m.Disconnect()
	s, err := m.OpenService(`WireGuardTunnel$` + tunnelName)
	if err != nil {
		return !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST)
	}
	s.Close()
	return true
}

// deviceUp uses a new wgctrl client each time: a client caches the adapter, and a reinstall makes a new one.
func deviceUp() bool {
	wg, err := wgctrl.New()
	if err != nil {
		return false
	}
	defer wg.Close()
	_, err = wg.Device(tunnelName)
	return err == nil
}

func (t *windowsTunnel) endpoint() (netip.AddrPort, error) { return deviceEndpoint() }

func (t *windowsTunnel) localPrefixes() []netip.Prefix {
	ifs, err := net.Interfaces()
	if err != nil {
		slog.Warn("cannot list the network interfaces", "error", err)
		return nil
	}
	var out []netip.Prefix
	for _, ifc := range ifs {
		if ifc.Name == tunnelName || ifc.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				ip, _ := netip.AddrFromSlice(n.IP)
				ones, _ := n.Mask.Size()
				out = append(out, netip.PrefixFrom(ip.Unmap(), ones).Masked())
			}
		}
	}
	return out
}

func (t *windowsTunnel) remove() error {
	t.last = nil
	if !tunnelServiceExists() {
		return nil
	}
	return wireguard("/uninstalltunnelservice", tunnelName)
}

// SecureDir creates dir, readable only by SYSTEM and the Administrators: it holds the private key (wgp0.conf and
// the managed config) and the log.
func SecureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
