//go:build unix

package apple

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/h44z/wg-portal/pkg/clientapi"
	"github.com/h44z/wg-portal/pkg/wgpclient"
)

var (
	nodeIp   = netip.MustParseAddr("10.99.0.1")
	clientIp = netip.MustParseAddr("10.99.0.2")
)

// socketTun is a VPN interface over one end of a socket pair, the other end is the system.
type socketTun struct {
	f      *os.File
	events chan tun.Event
}

func (t *socketTun) File() *os.File { return t.f }
func (t *socketTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.f.Read(bufs[0][offset:])
	sizes[0] = n
	return 1, err
}
func (t *socketTun) Write(bufs [][]byte, offset int) (int, error) {
	for i, b := range bufs {
		if _, err := t.f.Write(b[offset:]); err != nil {
			return i, err
		}
	}
	return len(bufs), nil
}
func (t *socketTun) MTU() (int, error)        { return 1420, nil }
func (t *socketTun) Name() (string, error)    { return "socket0", nil }
func (t *socketTun) Events() <-chan tun.Event { return t.events }
func (t *socketTun) BatchSize() int           { return 1 }
func (t *socketTun) Close() error             { close(t.events); return t.f.Close() }

// vpnInterface returns the interface's descriptor, and a ping from the system through it. As root on a Mac it is a real
// utun, else a socket pair.
func vpnInterface(t *testing.T) (fd int, ping func() bool) {
	if runtime.GOOS == "darwin" && os.Geteuid() == 0 {
		dev, err := tun.CreateTUN("utun", 1420)
		require.NoError(t, err)
		t.Cleanup(func() { dev.Close() })
		name, _ := dev.Name()
		for _, args := range [][]string{{"ifconfig", name, "inet", clientIp.String(), clientIp.String(), "alias", "up"},
			{"route", "-q", "-n", "add", "-inet", "10.99.0.1/32", "-interface", name}} {
			out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
			require.NoError(t, err, "%v: %s", args, out)
		}
		conn, err := dev.File().SyscallConn()
		require.NoError(t, err)
		require.NoError(t, conn.Control(func(f uintptr) { fd = int(f) }))
		t.Log("real interface " + name)
		return fd, func() bool { return exec.Command("ping", "-c", "1", "-t", "2", nodeIp.String()).Run() == nil }
	}

	old := openTun
	t.Cleanup(func() { openTun = old })
	openTun = func(f *os.File) (tun.Device, error) {
		return &socketTun{f: f, events: make(chan tun.Event, 1)}, nil
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	require.NoError(t, err)
	require.NoError(t, unix.SetNonblock(pair[1], true))
	system := os.NewFile(uintptr(pair[1]), "system")
	t.Cleanup(func() { system.Close(); unix.Close(pair[0]) })
	seq := uint16(0)
	return pair[0], func() bool {
		seq++
		if _, err := system.Write(echoRequest(clientIp, nodeIp, 7, seq)); err != nil {
			return false
		}
		_ = system.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 2000)
		n, err := system.Read(buf)
		// any other packet here would be an answer to a ping of the session's own
		return err == nil && n == 28 && buf[20] == 0 && buf[25] == 7 && buf[27] == byte(seq)
	}
}

func hexKey(k wgtypes.Key) string { return hex.EncodeToString(k[:]) }

// startNode is a jumper: WireGuard with a network stack that answers pings.
func startNode(t *testing.T, key, client wgtypes.Key) (int, *device.Device) {
	tunDev, _, err := netstack.CreateNetTUN([]netip.Addr{nodeIp}, nil, 1420)
	require.NoError(t, err)
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)
	require.NoError(t, dev.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nallowed_ip=%s/32\n", hexKey(key),
		hexKey(client), clientIp)))
	require.NoError(t, dev.Up())
	conf, err := dev.IpcGet()
	require.NoError(t, err)
	var port int
	_, rest, _ := strings.Cut(conf, "listen_port=")
	_, err = fmt.Sscan(rest, &port)
	require.NoError(t, err)
	return port, dev
}

func TestSession(t *testing.T) {
	newKey := func() wgtypes.Key {
		k, err := wgtypes.GeneratePrivateKey()
		require.NoError(t, err)
		return k
	}
	nodeKey, clientKey, coordKey := newKey(), newKey(), newKey()
	portA, nodeA := startNode(t, nodeKey, clientKey.PublicKey())
	portB, _ := startNode(t, nodeKey, clientKey.PublicKey())

	k, err := clientapi.DeriveKey(coordKey.String(), clientKey.PublicKey().String())
	require.NoError(t, err)
	var preferred, assigned atomic.Value
	preferred.Store("a")
	assigned.Store("")
	speeds := make(chan clientapi.SpeedStats, 1)
	coordinator := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		auth, err := clientapi.ParseAuthorization(r.Header.Get("Authorization"))
		if err != nil || clientapi.VerifyRequest(k, auth, r.Method, r.URL.Path, body, time.Now()) != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/client/jumper":
			var req clientapi.SetJumperRequest
			assert.NoError(t, json.Unmarshal(body, &req))
			preferred.Store(req.Jumper)
		case "/api/v1/client/exit":
			var req clientapi.SetExitRequest
			assert.NoError(t, json.Unmarshal(body, &req))
			assigned.Store(req.Exit)
		default:
			var req clientapi.PollRequest
			assert.NoError(t, json.Unmarshal(body, &req))
			if req.Stats != nil && req.Stats.SpeedTest != nil {
				speeds <- *req.Stats.SpeedTest
			}
		}
		out, _ := json.Marshal(clientapi.PollResponse{Mode: clientapi.ModeClient, JumperIp: nodeIp.String(),
			PreferredJumper: preferred.Load().(string), AssignedExit: assigned.Load().(string), Subnets: []string{"10.99.0.0/24"}, Jumpers: []clientapi.Jumper{
				{NodeId: "a", Ip: "127.0.0.1", Port: portA, Healthy: true},
				{NodeId: "b", Ip: "127.0.0.1", Port: portB, Healthy: true}}})
		w.Header().Set(clientapi.HeaderResponseSig, clientapi.SignResponse(k, auth.Sig, time.Now().Unix(), out))
		_, _ = w.Write(out)
	}))
	defer coordinator.Close()

	fd, systemPing := vpnInterface(t)
	s, err := Start(fmt.Sprintf(`[Interface]
# wgp-coordinator = %s
# wgp-coordinator-ip = 127.0.0.1
# wgp-coordinator-key = %s
# wgp-stats = on
Address = %s/32
PrivateKey = %s
DNS = 10.99.0.1, example.com

[Peer]
PublicKey = %s
Endpoint = 127.0.0.1:%d
AllowedIPs = 10.99.0.0/24
`, coordinator.URL, coordKey.PublicKey(), clientIp, clientKey, nodeKey.PublicKey(), portA),
		filepath.Join(t.TempDir(), "state.json"), "test")
	require.NoError(t, err)
	var applied atomic.Int32
	swift := make(chan struct{})
	go func() { // what the extension does
		defer close(swift)
		for {
			settings, ok := s.Next()
			if !ok {
				return
			}
			assert.Equal(t, []string{"10.99.0.1"}, settings.Dns)
			assert.Equal(t, []string{"example.com"}, settings.Search)
			assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}, settings.Routes)
			applied.Add(1)
			s.Give(fd)
		}
	}()
	on := func(node string) func() bool {
		return func() bool { l := s.Live(); return l != nil && l.NodeId == node }
	}
	ownPing := func() bool { _, ok := s.Ping(t.Context(), nodeIp); return ok }

	require.Eventually(t, on("a"), 10*time.Second, 50*time.Millisecond)
	require.Eventually(t, ownPing, 10*time.Second, 50*time.Millisecond, "the health check goes through the tunnel")
	require.Eventually(t, systemPing, 5*time.Second, 50*time.Millisecond, "the system's packets too, and only its own answers")

	s.NetworkChanged(false)
	s.NetworkChanged(true)
	require.Eventually(t, ownPing, 10*time.Second, 50*time.Millisecond, "after another network")

	require.NoError(t, s.Choose("node", "b"))
	require.Eventually(t, on("b"), 5*time.Second, 50*time.Millisecond, "the chosen node, without waiting for the next poll")
	require.NoError(t, s.Choose("node", "any"))
	assert.Empty(t, preferred.Load())
	require.NoError(t, s.Choose("exit", clientapi.ExitNone))
	require.Eventually(t, func() bool { return s.Live().AssignedExit == clientapi.ExitNone }, 5*time.Second, 50*time.Millisecond)
	assert.Error(t, s.Choose("exit", "nobody"))
	require.NoError(t, s.Choose("node", "a"))
	require.Eventually(t, on("a"), 5*time.Second, 50*time.Millisecond)
	require.Eventually(t, ownPing, 10*time.Second, 50*time.Millisecond)

	speed := clientapi.SpeedStats{Jumper: "a", Transport: clientapi.TransportPlain, Bps: 1e8}
	require.NoError(t, s.ReportSpeed(speed))
	assert.Equal(t, speed, <-speeds)
	s.cfg.ShareStats = false
	require.NoError(t, s.ReportSpeed(speed))
	assert.Empty(t, speeds, "not shared")

	start := time.Now()
	nodeA.Close()
	require.Eventually(t, on("b"), 40*time.Second, 100*time.Millisecond, "failover")
	t.Logf("failover after %s", time.Since(start).Round(time.Second))
	require.Eventually(t, ownPing, 10*time.Second, 50*time.Millisecond)
	require.Eventually(t, systemPing, 5*time.Second, 50*time.Millisecond)
	assert.EqualValues(t, 1, applied.Load(), "another node needs no new network settings")
	rx, tx, err := s.Traffic()
	require.NoError(t, err)
	assert.Positive(t, rx)
	assert.Positive(t, tx)

	s.Stop()
	<-swift
	_, err = unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	assert.NoError(t, err, "the extension's descriptor stays open")
}

func TestSettingsFullTunnel(t *testing.T) {
	p := netip.MustParsePrefix
	node, lan, direct := p("203.0.113.7/32"), p("192.168.1.0/24"), p("198.51.100.0/24")
	all := []netip.Prefix{p("0.0.0.0/0")}
	s := &Session{cfg: &wgpclient.Config{Addresses: []netip.Prefix{p("10.99.0.2/32")}}, direct: []netip.Prefix{direct}}
	got := s.settingsFor(wgpclient.TunnelSpec{Mtu: 1380, AllowedIps: wgpclient.SubtractPrefixes(all, []netip.Prefix{node, lan})})
	assert.Equal(t, all, got.Routes)
	assert.ElementsMatch(t, []netip.Prefix{node, lan, direct}, got.Excluded)
	assert.Equal(t, 1380, got.Mtu)

	for i := range 500 { // a long list must not stall the phone
		s.direct = append(s.direct, netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(11 + i%80), byte(i * 7), byte(i * 13), byte(i)}), 32))
	}
	start := time.Now()
	got = s.settingsFor(wgpclient.TunnelSpec{AllowedIps: all})
	t.Logf("%d excluded networks in %s", len(got.Excluded), time.Since(start))
	for _, d := range s.direct {
		assert.True(t, slices.ContainsFunc(got.Excluded, func(e netip.Prefix) bool { return e.Overlaps(d) }), d)
	}
}

func TestKeysAreBase64(t *testing.T) {
	s := &Session{cfg: &wgpclient.Config{PrivateKey: base64.StdEncoding.EncodeToString(make([]byte, 31))}}
	_, err := s.uapi(wgpclient.TunnelSpec{}, true, true)
	assert.ErrorContains(t, err, "private_key")
}
