package adapters

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

// clientMetrics is the connection quality the clients report, see docs/design/telemetry.md. Aggregates only: never a
// label that names a peer, a user or an address.
type clientMetrics struct {
	rtt, controlRtt, sessionSeconds, sessionBytes, peakRx, peakTx *prometheus.HistogramVec
	pingsSent, pingsLost, controlFailed, connects, connectsFailed *prometheus.CounterVec
	sessionsEnded, autoMoves                                      *prometheus.CounterVec
	reporters                                                     *prometheus.GaugeVec
	probeConnect, probeRtt, probeDownload                         *prometheus.HistogramVec
	speedTest                                                     *prometheus.HistogramVec
	probeRuns                                                     *prometheus.CounterVec
}

var clientLabels = []string{"jumper", "transport", "os", "asn"}

func newClientMetrics(reg prometheus.Registerer) clientMetrics {
	f := promauto.With(reg)
	// the buckets are fixed: changing them breaks the graphs across the change
	histogramOf := func(name, help string, lowest, highest float64, count int, labels []string) *prometheus.HistogramVec {
		return f.NewHistogramVec(prometheus.HistogramOpts{Name: "wgportal_" + name, Help: help,
			Buckets: prometheus.ExponentialBucketsRange(lowest, highest, count)}, labels)
	}
	histogram := func(name, help string, lowest, highest float64, count int) *prometheus.HistogramVec {
		return histogramOf("client_"+name, help, lowest, highest, count, clientLabels)
	}
	probeLabels := []string{"jumper", "transport", "asn"}
	counter := func(name, help string, labels ...string) *prometheus.CounterVec {
		return f.NewCounterVec(prometheus.CounterOpts{Name: "wgportal_client_" + name + "_total", Help: help}, labels)
	}
	return clientMetrics{
		rtt:        histogram("rtt_seconds", "Round trip to the jumper through the tunnel.", 0.001, 10, 24),
		controlRtt: histogram("control_rtt_seconds", "TCP connect to the jumper beside the tunnel.", 0.001, 10, 24),
		sessionSeconds: histogram("session_seconds", "How long the ended sessions lasted.",
			5, 7*24*3600, 20),
		sessionBytes: histogram("session_bytes", "Bytes both ways of the ended sessions.", 1e4, 1e12, 17),
		peakRx:       histogram("peak_rx_bps", "Peak download in a window with traffic, bits per second.", 1e5, 1e10, 26),
		peakTx:       histogram("peak_tx_bps", "Peak upload in a window with traffic, bits per second.", 1e5, 1e10, 26),

		pingsSent:      counter("pings_sent", "Pings to the jumper while a session was up.", clientLabels...),
		pingsLost:      counter("pings_lost", "Pings of these that were not answered.", clientLabels...),
		controlFailed:  counter("control_failed", "TCP connects to the jumper that failed.", clientLabels...),
		connects:       counter("connects", "New sessions that came up.", clientLabels...),
		connectsFailed: counter("connects_failed", "New sessions that never came up.", clientLabels...),
		sessionsEnded: counter("sessions_ended", "Ended sessions: ping = died, switch = left while working.",
			append([]string{"reason"}, clientLabels...)...),
		autoMoves: counter("auto_moves", "The auto strategy gave up a transport.", "from", "to", "os", "asn"),
		reporters: f.NewGaugeVec(prometheus.GaugeOpts{Name: "wgportal_client_reporters",
			Help: "Users, and own hosts, that reported from the network in the last 24 h."}, []string{"asn"}),

		speedTest: histogram("speedtest_bps", "Download of the speed tests users ran, bits per second.", 1e5, 1e10, 26),

		probeConnect: histogramOf("probe_connect_seconds", "Handshake and TCP connect of a test session.",
			0.001, 60, 28, probeLabels),
		probeRtt:      histogramOf("probe_rtt_seconds", "Round trip inside a test session.", 0.001, 10, 24, probeLabels),
		probeDownload: histogramOf("probe_download_bps", "Download of a test session, bits per second.", 1e5, 1e10, 26, probeLabels),
		probeRuns: f.NewCounterVec(prometheus.CounterOpts{Name: "wgportal_probe_runs_total",
			Help: "Test sessions of our own hosts: ok, connect_failed or download_failed."}, append(probeLabels, "result")),
	}
}

// ObserveClientLink adds one window of one client. The caller has checked the values.
func (m *MetricsServer) ObserveClientLink(os, asn string, s clientapi.LinkStats) {
	c, l := m.client, []string{s.Jumper, s.Transport, os, asn}
	// what happens rarely exists from the first report on: rate() misses the first event of a series that starts with it
	for _, h := range []*prometheus.HistogramVec{c.speedTest, c.sessionSeconds, c.sessionBytes, c.peakRx, c.peakTx} {
		h.WithLabelValues(l...)
	}
	for _, reason := range []string{clientapi.SessionPing, clientapi.SessionSwitch} {
		c.sessionsEnded.WithLabelValues(append([]string{reason}, l...)...)
	}
	for _, to := range []string{clientapi.TransportPlain, clientapi.TransportAwg, clientapi.TransportTls} {
		if to != s.Transport {
			c.autoMoves.WithLabelValues(s.Transport, to, os, asn)
		}
	}
	for _, ms := range s.RttMs {
		c.rtt.WithLabelValues(l...).Observe(ms / 1000)
	}
	if s.ControlMs > 0 {
		c.controlRtt.WithLabelValues(l...).Observe(s.ControlMs / 1000)
	}
	if s.PeakRxBps > 0 {
		c.peakRx.WithLabelValues(l...).Observe(s.PeakRxBps)
	}
	if s.PeakTxBps > 0 {
		c.peakTx.WithLabelValues(l...).Observe(s.PeakTxBps)
	}
	for _, e := range s.Sessions {
		c.sessionSeconds.WithLabelValues(l...).Observe(e.Seconds)
		c.sessionBytes.WithLabelValues(l...).Observe(e.Bytes)
		c.sessionsEnded.WithLabelValues(append([]string{e.Reason}, l...)...).Inc()
	}
	c.pingsSent.WithLabelValues(l...).Add(float64(s.PingsSent))
	c.pingsLost.WithLabelValues(l...).Add(float64(s.PingsLost))
	c.connects.WithLabelValues(l...).Add(float64(s.Connects))
	c.connectsFailed.WithLabelValues(l...).Add(float64(s.ConnectsFailed))
	failed := c.controlFailed.WithLabelValues(l...) // also without a failure: rate() needs the zero before the first one
	if s.ControlFailed {
		failed.Inc()
	}
}

func (m *MetricsServer) ObserveClientAutoMove(os, asn string, move clientapi.AutoMove) {
	m.client.autoMoves.WithLabelValues(move.From, move.To, os, asn).Inc()
}

// ObserveClientSpeedTest adds the result of a speed test a user ran.
func (m *MetricsServer) ObserveClientSpeedTest(os, asn string, s clientapi.SpeedStats) {
	m.client.speedTest.WithLabelValues(s.Jumper, s.Transport, os, asn).Observe(s.Bps)
}

// ObserveClientProbe adds one test session of one of our own hosts.
func (m *MetricsServer) ObserveClientProbe(asn string, p clientapi.ProbeStats) {
	c, l := m.client, []string{p.Jumper, p.Transport, asn}
	result := "ok"
	switch {
	case p.Failed:
		result = "connect_failed"
	case p.DownloadBps == 0:
		result = "download_failed"
	}
	for _, r := range []string{"ok", "connect_failed", "download_failed"} { // all exist from the start, for rate()
		runs := c.probeRuns.WithLabelValues(append(l, r)...)
		if r == result {
			runs.Inc()
		}
	}
	if p.Failed {
		return
	}
	c.probeConnect.WithLabelValues(l...).Observe(p.ConnectMs / 1000)
	for _, ms := range p.RttMs {
		c.probeRtt.WithLabelValues(l...).Observe(ms / 1000)
	}
	if p.DownloadBps > 0 {
		c.probeDownload.WithLabelValues(l...).Observe(p.DownloadBps)
	}
}

// SetClientReporters replaces the number of reporters of every network.
func (m *MetricsServer) SetClientReporters(perAsn map[string]int) {
	m.client.reporters.Reset()
	for asn, n := range perAsn {
		m.client.reporters.WithLabelValues(asn).Set(float64(n))
	}
}
