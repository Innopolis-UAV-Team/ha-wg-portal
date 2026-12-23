package wgpclient

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"time"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

// SpeedTest downloads from the node l is connected to, through the tunnel, for at most 10 s or 100 MB. Only when the user
// asks for it: it costs their data.
func SpeedTest(ctx context.Context, l *Live) (clientapi.SpeedStats, error) {
	ip, err := netip.ParseAddr(l.JumperIp)
	if err != nil || l.NodeId == "" {
		return clientapi.SpeedStats{}, errors.New("the tunnel is not connected to a node")
	}
	bps, err := Download(ctx, ip, clientapi.MaxDownload, 10*time.Second, nil)
	if err != nil {
		return clientapi.SpeedStats{}, fmt.Errorf("the node does not serve the speed test (is it older than this app?): %w", err)
	}
	return clientapi.SpeedStats{Jumper: l.NodeId, Transport: l.Transport, Bps: bps}, nil
}

// ReportSpeed sends the result to the coordinator. The caller checks that the user shares the statistics.
func (c *Coordinator) ReportSpeed(ctx context.Context, version string, s clientapi.SpeedStats) error {
	_, err := c.poll(ctx, version, &clientapi.Stats{Os: runtime.GOOS, SpeedTest: &s})
	return err
}
