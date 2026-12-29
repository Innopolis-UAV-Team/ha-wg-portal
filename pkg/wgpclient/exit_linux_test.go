//go:build !android

package wgpclient

import (
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

type fakeProc struct{ closed bool }

func (p *fakeProc) Close() error { p.closed = true; return nil }

// TestExitLadder: a stale link takes one step per 180 s: a new port, then TLS on the exit's path; a fresh handshake
// stops it; an unhealthy jumper starts it over and its processor is closed.
func TestExitLadder(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	clock = func() time.Time { return now }
	var dialed []string
	dialExit = func(tr clientapi.Transport, _ netip.AddrPort, host string) (netip.AddrPort, io.Closer, error) {
		dialed = append(dialed, host+tr.Path)
		return netip.MustParseAddrPort("127.0.0.1:4000"), &fakeProc{}, nil
	}
	t.Cleanup(func() { clock, dialExit, exitLinks = time.Now, dialTransport, map[linkKey]*exitLink{} })

	key := linkKey{2, netip.MustParseAddr("192.0.2.2"), 51905}
	j := clientapi.Jumper{NodeId: "b", MeshIndex: 2, Healthy: true, TlsHost: "b.example"}
	resp := &clientapi.PollResponse{ExitPort: 51905,
		Transports: []clientapi.Transport{{Kind: clientapi.TransportTls, Port: 443, Path: "/p"}}}
	step := func(handshake time.Time) (int, bool, io.Closer) {
		l, newPort, old := climb(key, j, resp, handshake)
		return l.step, newPort, old
	}

	if s, np, _ := step(time.Time{}); s != 1 || np {
		t.Fatalf("new link: step %d, new port %v", s, np)
	}
	now = now.Add(170 * time.Second)
	if s, np, _ := step(time.Time{}); s != 1 || np {
		t.Fatalf("170 s without a handshake: step %d, new port %v", s, np)
	}
	now = now.Add(20 * time.Second)
	if s, np, _ := step(time.Time{}); s != 2 || np != true || exitLinks[key].proc != nil {
		t.Fatalf("190 s: step %d, new port %v", s, np)
	}
	now = now.Add(60 * time.Second) // the step itself gives the link 180 s
	if s, np, _ := step(time.Time{}); s != 2 || np {
		t.Fatalf("60 s after the step: step %d, new port %v", s, np)
	}
	worked := now
	if s, _, _ := step(worked); s != 1 {
		t.Fatalf("a handshake on the new port: step %d, want 1", s)
	}
	now = now.Add(181 * time.Second)
	if s, np, _ := step(worked); s != 2 || !np || exitLinks[key].proc != nil {
		t.Fatalf("lost again: step %d, new port %v (a new port before TLS)", s, np)
	}
	now = now.Add(181 * time.Second)
	if s, np, _ := step(time.Time{}); s != 3 || !np || exitLinks[key].local.Port() != 4000 {
		t.Fatalf("stale again: step %d, new port %v", s, np)
	}
	if len(dialed) != 1 || dialed[0] != "b.example/p/x5" {
		t.Fatalf("dialed %v", dialed)
	}
	proc := exitLinks[key].proc.(*fakeProc)
	now = now.Add(400 * time.Second)
	if s, np, _ := step(now.Add(-time.Minute)); s != 3 || np {
		t.Fatalf("handshake a minute ago: step %d, new port %v", s, np)
	}
	j.Healthy = false
	if s, _, old := step(time.Time{}); s != 1 || old != proc || exitLinks[key].proc != nil {
		t.Fatalf("unhealthy jumper: step %d, old %v", s, old)
	}

	resp.Transports = nil // no TLS offered: new ports only
	j.Healthy = true
	for range 3 {
		now = now.Add(181 * time.Second)
		step(time.Time{})
	}
	if l := exitLinks[key]; l.step != 4 || l.proc != nil || len(dialed) != 1 {
		t.Fatalf("without TLS: step %d, processor %v, dialed %v", l.step, l.proc, dialed)
	}
}
