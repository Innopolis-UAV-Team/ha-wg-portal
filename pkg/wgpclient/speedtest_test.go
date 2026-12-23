package wgpclient

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDownload(t *testing.T) {
	status, endless := http.StatusOK, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "10.0.0.1:51999/download?bytes=5000", r.Host+r.URL.String())
		w.WriteHeader(status)
		for i := 0; i < 5 || endless; i++ {
			if _, err := w.Write(make([]byte, 1000)); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(10 * time.Millisecond)
		}
	}))
	defer srv.Close()
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	get := func(limit time.Duration) (float64, error) {
		return Download(context.Background(), netip.MustParseAddr("10.0.0.1"), 5000, limit, dial)
	}
	bps, err := get(5 * time.Second)
	require.NoError(t, err)
	assert.Greater(t, bps, 1000.0)
	assert.Less(t, bps, 1.1e6, "5000 bytes in at least 40 ms")

	endless = true
	bps, err = get(300 * time.Millisecond)
	require.NoError(t, err, "out of time is a result")
	assert.Positive(t, bps)

	endless, status = false, http.StatusServiceUnavailable
	_, err = get(5 * time.Second)
	assert.ErrorContains(t, err, "503")

	_, err = SpeedTest(context.Background(), &Live{Jumper: "vpn.example.com:51820"})
	assert.ErrorContains(t, err, "not connected")
}
