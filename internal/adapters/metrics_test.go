package adapters

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/h44z/wg-portal/internal/config"
	"github.com/h44z/wg-portal/internal/domain"
	"github.com/h44z/wg-portal/pkg/clientapi"
	"github.com/prometheus/client_golang/prometheus"
)

func TestDeletePeerMetricsRemovesAllPeerSeries(t *testing.T) {
	labels := []string{"interface", "addresses", "id", "name", "user"}
	m := &MetricsServer{
		peerIsConnected:          prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "peer_up_test"}, labels),
		peerLastHandshakeSeconds: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "peer_handshake_test"}, labels),
		peerReceivedBytesTotal:   prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "peer_received_test"}, labels),
		peerSendBytesTotal:       prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "peer_sent_test"}, labels),
	}
	addr, err := domain.CidrFromString("10.0.0.2/32")
	if err != nil {
		t.Fatal(err)
	}
	peer := &domain.Peer{
		Identifier:          "peer-id",
		InterfaceIdentifier: "wg0",
		DisplayName:         "peer",
		UserIdentifier:      "user",
		Interface:           domain.PeerInterfaceConfig{Addresses: []domain.Cidr{addr}},
	}
	m.UpdatePeerMetrics(peer, domain.PeerStatus{PeerId: peer.Identifier, IsConnected: true})
	m.DeletePeerMetrics(*peer)

	for name, collector := range map[string]prometheus.Collector{
		"up": m.peerIsConnected, "handshake": m.peerLastHandshakeSeconds,
		"received": m.peerReceivedBytesTotal, "sent": m.peerSendBytesTotal,
	} {
		ch := make(chan prometheus.Metric, 1)
		collector.Collect(ch)
		close(ch)
		if _, ok := <-ch; ok {
			t.Errorf("%s metric remained after peer deletion", name)
		}
	}
}

func TestDeletePeerMetricsLeavesRetainedPeerSeries(t *testing.T) {
	labels := []string{"interface", "addresses", "id", "name", "user"}
	m := &MetricsServer{
		peerIsConnected:          prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "peer_up_retained_test"}, labels),
		peerLastHandshakeSeconds: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "peer_handshake_retained_test"}, labels),
		peerReceivedBytesTotal:   prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "peer_received_retained_test"}, labels),
		peerSendBytesTotal:       prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "peer_sent_retained_test"}, labels),
	}
	deletedAddr, err := domain.CidrFromString("10.0.0.2/32")
	if err != nil {
		t.Fatal(err)
	}
	retainedAddr, err := domain.CidrFromString("10.0.0.3/32")
	if err != nil {
		t.Fatal(err)
	}
	deleted := &domain.Peer{Identifier: "deleted", InterfaceIdentifier: "wg0", DisplayName: "deleted", UserIdentifier: "user", Interface: domain.PeerInterfaceConfig{Addresses: []domain.Cidr{deletedAddr}}}
	retained := &domain.Peer{Identifier: "retained", InterfaceIdentifier: "wg0", DisplayName: "retained", UserIdentifier: "user", Interface: domain.PeerInterfaceConfig{Addresses: []domain.Cidr{retainedAddr}}}
	m.UpdatePeerMetrics(deleted, domain.PeerStatus{PeerId: deleted.Identifier, IsConnected: false})
	m.UpdatePeerMetrics(retained, domain.PeerStatus{PeerId: retained.Identifier, IsConnected: false})
	m.DeletePeerMetrics(*deleted)

	ch := make(chan prometheus.Metric, 2)
	m.peerIsConnected.Collect(ch)
	close(ch)
	count := 0
	for range ch {
		count++
	}
	if count != 1 {
		t.Fatalf("expected one retained peer series, got %d", count)
	}
}

func TestClientMetrics(t *testing.T) {
	cfg := &config.Config{}
	m := NewMetricsServer(cfg)
	m.ObserveClientLink("linux", "unknown", clientapi.LinkStats{Jumper: "alfa", Transport: "awg", RttMs: []float64{20, 30},
		PingsSent: 3, PingsLost: 1, ControlFailed: true, PeakRxBps: 5e6,
		Sessions: []clientapi.SessionStats{{Seconds: 60, Bytes: 1e6, Reason: clientapi.SessionPing}}})
	m.ObserveClientAutoMove("linux", "unknown", clientapi.AutoMove{From: "plain", To: "awg"})

	m.ObserveClientProbe("AS1", clientapi.ProbeStats{Jumper: "alfa", Transport: "tls", Failed: true})
	m.ObserveClientProbe("AS1", clientapi.ProbeStats{Jumper: "alfa", Transport: "awg", ConnectMs: 50, DownloadBps: 5e7})
	m.ObserveClientSpeedTest("linux", "AS1", clientapi.SpeedStats{Jumper: "alfa", Transport: "awg", Bps: 5e7})
	m.SetClientReporters(map[string]int{"gone": 1})
	m.SetClientReporters(map[string]int{"other": 2})

	rec := httptest.NewRecorder()
	m.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	const labels = `{asn="unknown",jumper="alfa",os="linux",transport="awg"}`
	for _, want := range []string{
		"wgportal_client_rtt_seconds_count" + labels + " 2",
		"wgportal_client_rtt_seconds_sum" + labels + " 0.05",
		"wgportal_client_pings_lost_total" + labels + " 1",
		"wgportal_client_control_failed_total" + labels + " 1",
		"wgportal_client_peak_rx_bps_count" + labels + " 1",
		`wgportal_client_sessions_ended_total{asn="unknown",jumper="alfa",os="linux",reason="ping",transport="awg"} 1`,
		"wgportal_client_speedtest_bps_count" + labels + " 0", // the zeros rate() needs before the first event
		`wgportal_client_sessions_ended_total{asn="unknown",jumper="alfa",os="linux",reason="switch",transport="awg"} 0`,
		`wgportal_client_auto_moves_total{asn="unknown",from="awg",os="linux",to="tls"} 0`,
		`wgportal_client_speedtest_bps_sum{asn="AS1",jumper="alfa",os="linux",transport="awg"} 5e+07`,
		`wgportal_probe_runs_total{asn="AS1",jumper="alfa",result="connect_failed",transport="tls"} 1`,
		`wgportal_probe_runs_total{asn="AS1",jumper="alfa",result="connect_failed",transport="awg"} 0`,
		`wgportal_probe_download_bps_sum{asn="AS1",jumper="alfa",transport="awg"} 5e+07`,
		`wgportal_client_reporters{asn="other"} 2`,
		`wgportal_client_auto_moves_total{asn="unknown",from="plain",os="linux",to="awg"} 1`,
	} {
		if !strings.Contains(rec.Body.String(), want+"\n") {
			t.Errorf("missing %s", want)
		}
	}
}

func TestClusterHealthMetrics(t *testing.T) {
	m := NewMetricsServer(&config.Config{})
	links, readErr := []domain.MeshLink{{A: "a", B: "b", State: domain.MeshLinkUp},
		{A: "a", B: "c", State: domain.MeshLinkDown}, {A: "b", B: "c", State: domain.MeshLinkUnknown}}, error(nil)
	probed := time.Now()
	nodes := []domain.NodeHealth{
		{HaNode: domain.HaNode{NodeId: "a", LastProbeAt: &probed, LastProbeOk: true}, Up: true, ConnectedPeers: 4},
		{HaNode: domain.HaNode{NodeId: "b", LastProbeAt: &probed}}, {HaNode: domain.HaNode{NodeId: "new"}, Up: true}}
	m.SetClusterHealth(func(context.Context) (domain.ClusterHealth, error) {
		return domain.ClusterHealth{Nodes: nodes, Links: links}, readErr
	})
	scrape := func() (int, string) {
		w := httptest.NewRecorder()
		m.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
		return w.Code, w.Body.String()
	}
	_, body := scrape()
	for _, want := range []string{`{node_a="a",node_b="b"} 1`, `{node_a="a",node_b="c"} 0`, `{node_a="b",node_b="c"} 0`} {
		if !strings.Contains(body, "wgportal_mesh_link_up"+want) {
			t.Errorf("%s is missing in:\n%s", want, body)
		}
	}
	for _, want := range []string{`up{node="a"} 1`, `up{node="b"} 0`, `probe_ok{node="a"} 1`, `probe_ok{node="b"} 0`,
		`connected_peers{node="a"} 4`, `connected_peers{node="b"} 0`} {
		if !strings.Contains(body, "wgportal_node_"+want+"\n") {
			t.Errorf("%s is missing in:\n%s", want, body)
		}
	}
	if strings.Contains(body, `wgportal_node_probe_ok{node="new"}`) {
		t.Error("a node that was never probed must not count as failing")
	}
	links, readErr = nil, errors.New("no database")
	if code, body := scrape(); code != 200 || strings.Contains(body, "wgportal_mesh_link_up{") {
		t.Errorf("a failed read must not break the scrape: %d\n%s", code, body)
	}
}
