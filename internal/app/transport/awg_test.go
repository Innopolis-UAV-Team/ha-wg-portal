package transport

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/h44z/wg-portal/internal/awg"
	"github.com/h44z/wg-portal/internal/domain"
	"github.com/h44z/wg-portal/pkg/clientapi"
)

var (
	clientIp = netip.MustParseAddr("10.0.0.2")
	serverIp = netip.MustParseAddr("10.0.0.1")
	awgOpts  = map[string]string{"Jc": "5", "Jmin": "40", "Jmax": "900", "S1": "40", "S2": "24", "S3": "16", "S4": "13",
		"HeaderProtectionKey": base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))}
)

// wgDevice is a userspace WireGuard, stock or the real amneziawg-go, with its packets on channels.
type wgDevice struct {
	in, out chan []byte // to and from the device's user
	set     func(string) error
	get     func() (string, error)
}

func uapi(priv wgtypes.Key, peer wgtypes.Key, allowed netip.Addr, endpoint string) string {
	s := fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=%s/32\n", hex.EncodeToString(priv[:]),
		hex.EncodeToString(peer[:]), allowed)
	if endpoint != "" {
		s += "endpoint=" + endpoint + "\n"
	}
	return s
}

func stock(t *testing.T, config string) wgDevice {
	tun := tuntest.NewChannelTUN()
	d := device.NewDevice(tun.TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "wg "))
	t.Cleanup(d.Close)
	require.NoError(t, d.IpcSet(config))
	require.NoError(t, d.Up())
	return wgDevice{tun.Outbound, tun.Inbound, d.IpcSet, d.IpcGet}
}

func amnezia(t *testing.T, config string) wgDevice {
	key, _ := base64.StdEncoding.DecodeString(awgOpts["HeaderProtectionKey"])
	profile := "header_protection_key=" + hex.EncodeToString(key) + "\n"
	for k, v := range awgOpts {
		if k != "HeaderProtectionKey" {
			profile += strings.ToLower(k) + "=" + v + "\n"
		}
	}
	tun := awgtun.NewChannelTUN()
	d := awgdevice.NewDevice(tun.TUN(), awgconn.NewDefaultBind(), awgdevice.NewLogger(awgdevice.LogLevelError, "awg "))
	t.Cleanup(d.Close)
	require.NoError(t, d.IpcSet(profile+config))
	require.NoError(t, d.Up())
	return wgDevice{tun.Outbound, tun.Inbound, d.IpcSet, d.IpcGet}
}

func (d wgDevice) value(t *testing.T, key string) string {
	s, err := d.get()
	require.NoError(t, err)
	for sc := bufio.NewScanner(strings.NewReader(s)); sc.Scan(); {
		if v, ok := strings.CutPrefix(sc.Text(), key+"="); ok {
			return v
		}
	}
	return ""
}

func ping(t *testing.T, from, to wgDevice, src, dst netip.Addr) {
	t.Helper()
	pkt := tuntest.Ping(dst, src)
	// resent like real traffic: amneziawg-go can send its first packet without the S4 padding, which the other end drops
	for range 40 {
		from.in <- pkt
		select {
		case got := <-to.out:
			assert.Equal(t, pkt, got)
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
	t.Fatal("the ping did not arrive")
}

func key(t *testing.T) wgtypes.Key {
	k, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	return k
}

// jumper starts a stock WireGuard server for the client key and the awg listener in front of it.
func jumper(t *testing.T, server, client wgtypes.Key) (*Manager, *awgListener, wgDevice, string) {
	wg := stock(t, uapi(server, client.PublicKey(), clientIp, ""))
	var wgPort int
	_, err := fmt.Sscan(wg.value(t, "listen_port"), &wgPort)
	require.NoError(t, err)
	m := NewManager(nil, "", "")
	l, err := m.listen(domain.Interface{KeyPair: domain.KeyPair{PublicKey: server.PublicKey().String()}, ListenPort: wgPort},
		clientapi.Transport{Kind: clientapi.TransportAwg, Awg: awgOpts}) // port 0: any free one
	require.NoError(t, err)
	t.Cleanup(l.Close)
	al := l.(*awgListener)
	return m, al, wg, fmt.Sprintf("127.0.0.1:%d", al.conn.LocalAddr().(*net.UDPAddr).Port)
}

func dialAwg(t *testing.T, endpoint string) string {
	p, err := awg.Parse(awgOpts)
	require.NoError(t, err)
	c, err := awg.Dial(p, netip.MustParseAddrPort(endpoint))
	require.NoError(t, err)
	t.Cleanup(func() { c.Close() })
	return c.Addr().String()
}

// TestInterop runs the translators against the real amneziawg-go and stock WireGuard, both ways.
func TestInterop(t *testing.T) {
	t.Run("amneziawg app to the jumper", func(t *testing.T) {
		t.Parallel()
		server, client := key(t), key(t)
		m, _, wg, endpoint := jumper(t, server, client)
		app := amnezia(t, uapi(client, server.PublicKey(), serverIp, endpoint))
		ping(t, app, wg, clientIp, serverIp)
		ping(t, wg, app, serverIp, clientIp)

		seen := wg.value(t, "endpoint")
		assert.True(t, netip.MustParsePrefix("127.64.0.0/10").Contains(netip.MustParseAddrPort(seen).Addr()), seen)
		remote, transport := m.Resolve(seen)
		assert.Equal(t, "127.0.0.1:"+app.value(t, "listen_port"), remote, "the client's real address")
		assert.Equal(t, clientapi.TransportAwg, transport)
	})
	t.Run("managed client to the jumper", func(t *testing.T) {
		t.Parallel()
		server, client := key(t), key(t)
		_, _, wg, endpoint := jumper(t, server, client)
		tunnel := stock(t, uapi(client, server.PublicKey(), serverIp, dialAwg(t, endpoint)))
		ping(t, tunnel, wg, clientIp, serverIp)
		ping(t, wg, tunnel, serverIp, clientIp)
	})
	t.Run("managed client to an amneziawg server", func(t *testing.T) {
		t.Parallel()
		server, client := key(t), key(t)
		srv := amnezia(t, uapi(server, client.PublicKey(), clientIp, ""))
		tunnel := stock(t, uapi(client, server.PublicKey(), serverIp, dialAwg(t, "127.0.0.1:"+srv.value(t, "listen_port"))))
		ping(t, tunnel, srv, clientIp, serverIp)
		ping(t, srv, tunnel, serverIp, clientIp)
	})
}

// TestFlows: only an initiation for this jumper opens a flow, only an accepted one becomes a session, within the limits.
func TestFlows(t *testing.T) {
	server := key(t)
	m, l, _, endpoint := jumper(t, server, key(t))
	flows := func() int {
		l.mu.Lock()
		defer l.mu.Unlock()
		return len(l.flows)
	}

	// valid for another jumper's key only
	stranger := stock(t, uapi(key(t), key(t).PublicKey(), serverIp, dialAwg(t, endpoint)))
	stranger.in <- tuntest.Ping(serverIp, clientIp)
	time.Sleep(300 * time.Millisecond)
	assert.Zero(t, flows(), "wrong mac1")

	// knows the jumper's key, but is no peer: WireGuard does not answer
	stranger = stock(t, uapi(key(t), server.PublicKey(), serverIp, dialAwg(t, endpoint)))
	stranger.in <- tuntest.Ping(serverIp, clientIp)
	require.Eventually(t, func() bool { return flows() == 1 }, 3*time.Second, 10*time.Millisecond)
	time.Sleep(300 * time.Millisecond)
	m.sessions.Range(func(k, v any) bool { t.Errorf("session %v %v", k, v); return true })
	l.mu.Lock()
	for _, f := range l.flows {
		f.last.Store(time.Now().Add(time.Hour).UnixNano())
		assert.WithinDuration(t, f.started.Add(answerTimeout), f.expires(), 0, "retries do not keep it alive")
	}
	l.mu.Unlock()

	// a full table gives up an unanswered flow for a new client, but never an answered one
	l.mu.Lock()
	for i := 0; len(l.flows) < maxFlows; i++ {
		f := &awgFlow{client: netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}), 1), started: time.Now()}
		f.wg, _ = net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9})
		f.up.Store(true)
		l.flows[f.client], l.perIp[source(f.client.Addr())] = f, 1
	}
	l.mu.Unlock()
	fresh := netip.MustParseAddrPort("203.0.113.9:1000")
	f := l.flow(fresh, true)
	require.NotNil(t, f, "the stranger's flow makes room")
	assert.Equal(t, maxFlows, flows())
	f.up.Store(true)
	assert.Nil(t, l.flow(netip.MustParseAddrPort("203.0.113.10:1000"), true), "every flow is in use")
	l.mu.Lock()
	for _, f := range l.flows {
		if f.client != fresh {
			l.remove(f)
		}
	}
	l.mu.Unlock()

	// closing the listener ends the flows
	l.Close()
	require.Eventually(t, func() bool { return flows() == 0 && len(l.perIp) == 0 }, 3*time.Second, 10*time.Millisecond)

	for i := range 20 {
		assert.Equal(t, i < handshakeBurst, m.allow(netip.MustParseAddr("203.0.113.1")), i)
	}
	assert.True(t, m.allow(netip.MustParseAddr("203.0.113.2")), "the limit is per client address")
	assert.Equal(t, source(netip.MustParseAddr("2001:db8::1")), source(netip.MustParseAddr("2001:db8::2")))
}

func TestResolveAndAddresses(t *testing.T) {
	m := NewManager(nil, "", "")
	remote, transport := m.Resolve("203.0.113.7:51820")
	assert.Equal(t, "203.0.113.7:51820 plain", remote+" "+transport)
	remote, transport = m.Resolve("127.64.0.1:4000")
	assert.Equal(t, "127.64.0.1:4000 ", remote+" "+transport, "no session, e.g. after a restart")

	m.next.Store(1<<32 - 3) // the addresses wrap inside 127.64.0.0/10
	seen := map[string]bool{}
	for range 5 {
		c, err := m.dial(9)
		require.NoError(t, err)
		ip := c.LocalAddr().(*net.UDPAddr).IP
		c.Close()
		assert.True(t, netip.MustParsePrefix("127.64.0.0/10").Contains(netip.MustParseAddr(ip.String())), ip)
		seen[ip.String()] = true
	}
	assert.Len(t, seen, 5)
}

// TestApply: the listeners follow the settings.
func TestApply(t *testing.T) {
	m := NewManager(nil, "", "")
	probe, err := net.ListenUDP("udp", nil)
	require.NoError(t, err)
	port := probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()
	iface := domain.Interface{Identifier: "wg0", Type: domain.InterfaceTypeServer, ListenPort: 1,
		KeyPair:    domain.KeyPair{PublicKey: key(t).PublicKey().String()},
		Transports: []clientapi.Transport{{Kind: clientapi.TransportAwg, Port: port, Awg: awgOpts}}}
	current := func() listener {
		require.Len(t, m.listeners, 1)
		for _, l := range m.listeners {
			return l
		}
		return nil
	}
	m.apply([]domain.Interface{iface})
	first := current()
	m.apply([]domain.Interface{iface})
	assert.Same(t, first, current(), "unchanged")
	iface.ListenPort = 2
	m.apply([]domain.Interface{iface}) // the same port again
	assert.NotSame(t, first, current())
	iface.Transports = nil
	m.apply([]domain.Interface{iface})
	assert.Empty(t, m.listeners)
}
