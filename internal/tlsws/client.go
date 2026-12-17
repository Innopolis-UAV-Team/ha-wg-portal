// Package tlsws is the client of the tls transport: WireGuard datagrams as WebSocket messages over TLS, which looks like
// a browser that opened a web site. The jumper's side is internal/app/transport, see docs/design/transports.md.
package tlsws

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	utls "github.com/refraction-networking/utls"
)

const (
	// BufferSize holds any datagram of a tunnel, also with jumbo frames.
	BufferSize = 1 << 14
	// WriteTimeout ends a connection whose peer is gone.
	WriteTimeout = 10 * time.Second

	dialTimeout = 10 * time.Second
	redialDelay = 2 * time.Second // less than the failed pings that make the client leave the jumper
)

// Client is the client's processor: the stock WireGuard tunnel sends to Addr, the jumper gets a WebSocket. It connects
// again until it is closed, always to the same jumper.
type Client struct {
	url    string
	dialer websocket.Dialer
	local  *net.UDPConn                   // the tunnel's endpoint, on 127.0.0.1
	tunnel atomic.Pointer[netip.AddrPort] // where the tunnel sends from
	ctx    context.Context
	cancel context.CancelFunc
}

// Dial starts a processor to the jumper's address, which serves path under the DNS name host. roots are the trusted
// CAs, nil for the system's. It does not wait for the connection.
func Dial(host, path string, jumper netip.AddrPort, roots *x509.CertPool) (*Client, error) {
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	c := &Client{url: "wss://" + host + path, local: local}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	c.dialer = websocket.Dialer{HandshakeTimeout: dialTimeout,
		NetDialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) { // by IP: no DNS query for the name
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", jumper.String())
			if err != nil {
				return nil, err
			}
			tlsConn, err := handshake(ctx, conn, &utls.Config{ServerName: host, RootCAs: roots})
			if err != nil {
				conn.Close()
				return nil, err
			}
			return tlsConn, nil
		}}
	go c.run()
	return c, nil
}

// Addr is the endpoint to give the tunnel.
func (c *Client) Addr() netip.AddrPort { return c.local.LocalAddr().(*net.UDPAddr).AddrPort() }

func (c *Client) Close() error {
	c.cancel()
	return c.local.Close()
}

func (c *Client) run() {
	for c.ctx.Err() == nil {
		// what the tunnel sends meanwhile waits in the socket, so its handshake goes out with the connection
		ws, _, err := c.dialer.DialContext(c.ctx, c.url, nil)
		if err == nil {
			slog.Info("tls: connected to the jumper")
			err = c.carry(ws)
		}
		if c.ctx.Err() == nil {
			slog.Warn("tls: no connection to the jumper, retrying", "error", err)
		}
		select {
		case <-c.ctx.Done():
		case <-time.After(redialDelay):
		}
	}
}

// carry passes datagrams both ways until the connection or the client ends.
func (c *Client) carry(ws *websocket.Conn) error {
	received := make(chan error, 1)
	go func() {
		buf := make([]byte, BufferSize)
		for {
			n, err := Read(ws, buf)
			if err != nil {
				received <- err
				_ = c.local.SetReadDeadline(time.Now()) // ends the loop below
				return
			}
			if tunnel := c.tunnel.Load(); tunnel != nil {
				_, _ = c.local.WriteToUDPAddrPort(buf[:n], *tunnel) // lost, as any datagram can be
			}
		}
	}()
	buf := make([]byte, BufferSize)
	for {
		n, from, err := c.local.ReadFromUDPAddrPort(buf)
		if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, net.ErrClosed) {
			break
		}
		if err != nil { // the socket stays usable
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if old := c.tunnel.Load(); old == nil || *old != from {
			c.tunnel.Store(&from)
		}
		if Write(ws, buf[:n]) != nil {
			break
		}
	}
	ws.Close()
	err := <-received
	_ = c.local.SetReadDeadline(time.Time{})
	return err
}

// Read reads one datagram into buf, which must have BufferSize.
func Read(ws *websocket.Conn, buf []byte) (int, error) {
	_, r, err := ws.NextReader()
	if err != nil {
		return 0, err
	}
	n, err := io.ReadFull(r, buf)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return n, nil
	}
	if err == nil {
		err = errors.New("message too long")
	}
	return n, err
}

// Write sends one datagram. It is for one goroutine at a time.
func Write(ws *websocket.Conn, datagram []byte) error {
	_ = ws.SetWriteDeadline(time.Now().Add(WriteTimeout))
	return ws.WriteMessage(websocket.BinaryMessage, datagram)
}
