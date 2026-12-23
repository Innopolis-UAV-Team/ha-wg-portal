package wgpclient

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"time"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

// The transport probes of our own hosts ("Tier 2" in docs/design/telemetry.md): a short test session to every jumper over
// every transport, one after the other, so only the wrapping differs. They use a peer of their own and a WireGuard inside
// this process (package tunprobe), so the host's tunnel and routes stay as they are.

const (
	probeInterval = time.Hour        // each run may move 25 MB per jumper and transport
	probeTimeout  = 40 * time.Second // of one test session
)

// ProbeTarget is one test session.
type ProbeTarget struct {
	Endpoint     netip.AddrPort // the jumper, or this host's processor of the transport
	PublicKey    string
	PrivateKey   string
	PresharedKey string
	Address      netip.Addr // of the probe peer
	JumperIp     netip.Addr // serves the download
	Mtu          int
}

// Prober runs a test session and fills in everything but the jumper and the transport: tunprobe.Measure. ok is false if
// it says nothing about the network, e.g. the jumper is too old to serve the download.
type Prober func(ctx context.Context, t ProbeTarget) (s clientapi.ProbeStats, ok bool)

// probeLinks tests every jumper of resp over every transport it offers.
func probeLinks(ctx context.Context, cfg *Config, resp *clientapi.PollResponse, mtu int, probe Prober) []clientapi.ProbeStats {
	addr, err := netip.ParseAddr(resp.Probe.Address)
	jumperIp, err2 := netip.ParseAddr(resp.JumperIp)
	if err != nil || err2 != nil {
		slog.Warn("transport probes: invalid address", "probe", resp.Probe.Address, "jumper", resp.JumperIp)
		return nil
	}
	var out []clientapi.ProbeStats
	for _, j := range resp.Jumpers {
		ep, ok := jumperEndpoint(j)
		if !ok {
			continue
		}
		transports := []clientapi.Transport{{Kind: clientapi.TransportPlain}}
		for _, t := range resp.Transports {
			if ValidStrategy(t.Kind) == nil && (t.Kind != clientapi.TransportTls || j.TlsHost != "") {
				transports = append(transports, t)
			}
		}
		// a random order: none always goes first, before a throttle notices the traffic
		rand.Shuffle(len(transports), func(a, b int) { transports[a], transports[b] = transports[b], transports[a] })
		for _, t := range transports {
			local, proc, err := dialTransport(t, ep, j.TlsHost)
			if err != nil {
				slog.Warn("transport probes: cannot start the transport", "transport", t.Kind, "error", err)
				continue
			}
			probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
			s, ok := probe(probeCtx, ProbeTarget{Endpoint: local, PublicKey: cfg.PeerPublicKey,
				PrivateKey: resp.Probe.PrivateKey, PresharedKey: resp.Probe.PresharedKey, Address: addr,
				JumperIp: jumperIp, Mtu: mtu})
			cancel()
			if proc != nil {
				_ = proc.Close()
			}
			if ctx.Err() != nil {
				return nil
			}
			if ok {
				s.Jumper, s.Transport = j.NodeId, t.Kind
				out = append(out, s)
			}
		}
	}
	slog.Info("transport probes done", "sessions", len(out))
	return out
}
