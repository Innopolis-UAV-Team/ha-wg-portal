package awg

import (
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

// BufferSize holds any datagram of a tunnel that passed CheckMtu; a longer one is cut and dropped as garbage.
const BufferSize = 2048

// Client is the client's translator: the stock WireGuard tunnel sends to Addr, the jumper gets AmneziaWG. A mesh link
// between two jumpers has one at each end.
type Client struct {
	profile *Profile
	jumper  netip.AddrPort
	anyFrom bool                           // accept the jumper's packets from any address
	local   *net.UDPConn                   // the tunnel's endpoint, on 127.0.0.1
	remote  *net.UDPConn                   // to the jumper; not connected, so it follows the host to another network
	tunnel  atomic.Pointer[netip.AddrPort] // where the tunnel sends from
}

// Dial starts a translator to the jumper's AmneziaWG port.
func Dial(p *Profile, jumper netip.AddrPort) (*Client, error) { return dial(p, jumper, 0, nil) }

// DialMesh starts one end of a mesh link: the other jumper sends to port, and the tunnel is at tunnel, so that packets
// reach it before it has sent any. NAT may change the other jumper's address, so that is not checked: without the
// link's profile no packet gets through, and WireGuard authenticates them anyway.
// shortcut: one system call per packet, about 300 Mbit/s in the lab; batch them if traffic between jumpers needs more.
func DialMesh(p *Profile, jumper netip.AddrPort, port int, tunnel netip.AddrPort) (*Client, error) {
	return dial(p, jumper, port, &tunnel)
}

func dial(p *Profile, jumper netip.AddrPort, port int, tunnel *netip.AddrPort) (*Client, error) {
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	network := "udp4"
	if jumper.Addr().Is6() {
		network = "udp6"
	}
	remote, err := net.ListenUDP(network, &net.UDPAddr{Port: port})
	if err != nil {
		local.Close()
		return nil, err
	}
	c := &Client{profile: p, jumper: jumper, anyFrom: port != 0, local: local, remote: remote}
	c.tunnel.Store(tunnel)
	go c.send()
	go c.receive()
	return c, nil
}

// Addr is the endpoint to give the tunnel.
func (c *Client) Addr() netip.AddrPort { return c.local.LocalAddr().(*net.UDPAddr).AddrPort() }

func (c *Client) Close() error { return errors.Join(c.local.Close(), c.remote.Close()) }

func (c *Client) send() {
	buf, out := make([]byte, BufferSize), make([]byte, 0, 2*BufferSize)
	ReadLoop(c.local, buf, func(n int, from netip.AddrPort) {
		pkt, t := c.profile.Encode(out, buf[:n])
		if t == 0 {
			return
		}
		if old := c.tunnel.Load(); old == nil || *old != from {
			c.tunnel.Store(&from)
		}
		if t == TypeInitiation {
			for _, junk := range c.profile.Junk() {
				_, _ = c.remote.WriteToUDPAddrPort(junk, c.jumper)
			}
		}
		_, _ = c.remote.WriteToUDPAddrPort(pkt, c.jumper) // lost, as any datagram can be
	})
}

func (c *Client) receive() {
	buf := make([]byte, BufferSize)
	ReadLoop(c.remote, buf, func(n int, from netip.AddrPort) {
		tunnel := c.tunnel.Load()
		if from != c.jumper && !c.anyFrom || tunnel == nil {
			return
		}
		if msg, t := c.profile.Decode(buf[:n]); t != 0 {
			_, _ = c.local.WriteToUDPAddrPort(msg, *tunnel)
		}
	})
}

// ReadLoop calls handle for every datagram conn gets until conn is closed. Other errors (an ICMP error, the network
// going down) pass: the socket stays usable.
func ReadLoop(conn *net.UDPConn, buf []byte, handle func(n int, from netip.AddrPort)) {
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			slog.Debug("awg: read failed", "socket", conn.LocalAddr(), "error", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		handle(n, netip.AddrPortFrom(from.Addr().Unmap(), from.Port()))
	}
}
