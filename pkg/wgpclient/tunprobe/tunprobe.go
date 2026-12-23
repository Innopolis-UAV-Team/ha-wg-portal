// Package tunprobe runs the test sessions of wgpclient's transport probes with a WireGuard and a TCP stack inside this
// process: no root, no interface, no route. It is a package of its own because it brings gVisor into the binary, which
// only InnoAccess for Linux needs.
package tunprobe

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/h44z/wg-portal/pkg/clientapi"
	"github.com/h44z/wg-portal/pkg/wgpclient"
)

const (
	connectTimeout = 15 * time.Second // three handshake attempts of WireGuard
	rttSamples     = 5
	downloadSize   = 25_000_000
	downloadLimit  = 10 * time.Second
)

// Measure is a wgpclient.Prober.
func Measure(ctx context.Context, t wgpclient.ProbeTarget) (s clientapi.ProbeStats, ok bool) {
	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{t.Address}, nil, t.Mtu)
	if err != nil {
		slog.Warn("transport probe: cannot create the network stack", "error", err)
		return s, false
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	uapi, err := uapiConfig(t)
	if err == nil {
		err = dev.IpcSet(uapi)
	}
	if err == nil {
		err = dev.Up()
	}
	if err != nil {
		slog.Warn("transport probe: cannot start WireGuard", "error", err)
		return s, false
	}
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return tnet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(t.JumperIp, clientapi.DownloadPort))
	}
	connect := func(timeout time.Duration) (float64, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		start := time.Now()
		c, err := dial(ctx, "", "")
		if err != nil {
			return 0, err
		}
		ms := float64(time.Since(start)) / float64(time.Millisecond)
		return ms, c.Close()
	}

	s.ConnectMs, err = connect(connectTimeout)
	if err != nil {
		if strings.Contains(err.Error(), "refused") { // the tunnel works, but an older node serves no download
			slog.Info("transport probe: the node serves no download, update it", "endpoint", t.Endpoint)
			return s, false
		}
		return clientapi.ProbeStats{Failed: true}, true
	}
	for range rttSamples {
		if ms, err := connect(2 * time.Second); err == nil {
			s.RttMs = append(s.RttMs, ms)
		}
	}
	s.DownloadBps, err = wgpclient.Download(ctx, t.JumperIp, downloadSize, downloadLimit, dial)
	if err != nil {
		slog.Info("transport probe: the download failed", "endpoint", t.Endpoint, "error", err)
	}
	return s, true
}

func uapiConfig(t wgpclient.ProbeTarget) (string, error) {
	var b strings.Builder
	for _, k := range []struct{ name, value string }{{"private_key", t.PrivateKey}, {"public_key", t.PublicKey},
		{"preshared_key", t.PresharedKey}} {
		if k.value == "" && k.name == "preshared_key" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(k.value)
		if err != nil || len(raw) != 32 {
			return "", errors.New("invalid " + k.name)
		}
		fmt.Fprintf(&b, "%s=%s\n", k.name, hex.EncodeToString(raw))
	}
	fmt.Fprintf(&b, "endpoint=%s\nallowed_ip=%s/%d\n", t.Endpoint, t.JumperIp, t.JumperIp.BitLen())
	return b.String(), nil
}
