package tlsws

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"

	utls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/assert"
)

// TestHello: the ClientHello is the one of Chrome for a WebSocket.
func TestHello(t *testing.T) {
	var got *tls.ClientHelloInfo
	server, client := net.Pipe()
	stop := errors.New("seen")
	go func() {
		_ = tls.Server(server, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			got = h
			return nil, stop
		}}).Handshake()
		server.Close()
	}()
	_, err := handshake(context.Background(), client, &utls.Config{ServerName: "www.example.com"})
	assert.Error(t, err)
	assert.Equal(t, []string{"http/1.1"}, got.SupportedProtos)
	assert.Equal(t, "www.example.com", got.ServerName)
	assert.Contains(t, got.Extensions, uint16(51764), "trust_anchors")
	assert.NotContains(t, got.Extensions, uint16(17613), "ALPS goes with HTTP/2 only")
	assert.Len(t, got.SignatureSchemes, 12)
	assert.Len(t, got.Extensions, 18)
}
