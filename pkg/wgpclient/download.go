package wgpclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

// Download fetches up to size bytes from the jumper at its tunnel address for at most limit and returns the bits per
// second, counted from the first byte on. dial connects through the tunnel, nil = the host's routes.
func Download(ctx context.Context, jumperIp netip.Addr, size int, limit time.Duration,
	dial func(ctx context.Context, network, addr string) (net.Conn, error)) (float64, error) {
	if dial == nil {
		dial = (&net.Dialer{Timeout: dialTimeout}).DialContext
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true}}
	url := fmt.Sprintf("http://%s%s?bytes=%d", netip.AddrPortFrom(jumperIp, clientapi.DownloadPort),
		clientapi.DownloadPath, size)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("the node answered %s", resp.Status)
	}
	start := time.Now()
	n, err := io.Copy(io.Discard, resp.Body)
	elapsed := time.Since(start).Seconds()
	if err != nil && !errors.Is(err, context.DeadlineExceeded) { // out of time is a result, a broken connection is none
		return 0, err
	}
	if n == 0 || elapsed <= 0 {
		return 0, errors.New("no data arrived")
	}
	return float64(n) * 8 / elapsed, nil
}
