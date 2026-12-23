package tunprobe

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/h44z/wg-portal/pkg/clientapi"
	"github.com/h44z/wg-portal/pkg/wgpclient"
)

// TestMeasure runs a probe against a jumper in this process: with the download, without it, and unreachable.
func TestMeasure(t *testing.T) {
	jumperKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	probeKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	psk, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	jumperIp, probeIp := netip.MustParseAddr("10.11.12.1"), netip.MustParseAddr("10.11.12.9")

	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{jumperIp}, nil, 1380)
	require.NoError(t, err)
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	uapi, err := uapiConfig(wgpclient.ProbeTarget{PrivateKey: jumperKey.String(), PublicKey: probeKey.PublicKey().String(),
		PresharedKey: psk.String(), JumperIp: probeIp, Endpoint: netip.MustParseAddrPort("127.0.0.1:9")})
	require.NoError(t, err)
	require.NoError(t, dev.IpcSet(uapi))
	require.NoError(t, dev.Up())
	state, err := dev.IpcGet()
	require.NoError(t, err)
	var port uint64
	for line := range strings.Lines(state) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "listen_port="); ok {
			port, err = strconv.ParseUint(v, 10, 16)
			require.NoError(t, err)
		}
	}
	target := wgpclient.ProbeTarget{Endpoint: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)),
		PublicKey: jumperKey.PublicKey().String(), PrivateKey: probeKey.String(), PresharedKey: psk.String(),
		Address: probeIp, JumperIp: jumperIp, Mtu: 1380}

	_, ok := Measure(context.Background(), target)
	assert.False(t, ok, "a node without the download is no failure of the network")

	l, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(jumperIp, clientapi.DownloadPort))
	require.NoError(t, err)
	go func() {
		_ = http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.CopyN(w, neverEnding{}, 3_000_000)
		}))
	}()
	s, ok := Measure(context.Background(), target)
	assert.True(t, ok)
	assert.False(t, s.Failed)
	assert.Positive(t, s.ConnectMs)
	assert.Len(t, s.RttMs, rttSamples)
	assert.Greater(t, s.DownloadBps, 1e6)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	target.PublicKey = probeKey.PublicKey().String() // nobody answers this handshake
	s, ok = Measure(ctx, target)
	assert.True(t, ok)
	assert.Equal(t, clientapi.ProbeStats{Failed: true}, s)
}

type neverEnding struct{}

func (neverEnding) Read(p []byte) (int, error) { return len(p), nil }
