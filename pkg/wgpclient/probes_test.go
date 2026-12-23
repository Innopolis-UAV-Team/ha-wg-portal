package wgpclient

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

func TestProbeLinks(t *testing.T) {
	resp := &clientapi.PollResponse{JumperIp: "10.0.0.1", Probe: &clientapi.Probe{Address: "10.0.0.9", PrivateKey: "k"},
		Transports: []clientapi.Transport{{Kind: "tls", Port: 443, Path: "/x"}, {Kind: "newer", Port: 1}},
		Jumpers: []clientapi.Jumper{{NodeId: "a", Ip: "203.0.113.1", Port: 51820, TlsHost: "a.example.com"},
			{NodeId: "b", Ip: "203.0.113.2", Port: 51820}, {NodeId: "old", Ip: "203.0.113.3", Port: 51820}}}
	got := probeLinks(context.Background(), &Config{PeerPublicKey: "pub"}, resp, 1380,
		func(_ context.Context, p ProbeTarget) (clientapi.ProbeStats, bool) {
			assert.Equal(t, "10.0.0.9 10.0.0.1 k pub", p.Address.String()+" "+p.JumperIp.String()+" "+p.PrivateKey+" "+p.PublicKey)
			if p.Endpoint.Addr().IsLoopback() {
				return clientapi.ProbeStats{Failed: true}, true
			}
			return clientapi.ProbeStats{ConnectMs: 1}, p.Endpoint.Addr().String() != "203.0.113.3"
		})
	assert.ElementsMatch(t, []clientapi.ProbeStats{{Jumper: "a", Transport: "plain", ConnectMs: 1},
		{Jumper: "a", Transport: "tls", Failed: true}, {Jumper: "b", Transport: "plain", ConnectMs: 1}}, got)
}
