package routing

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDownloadServer(t *testing.T) {
	d := newDownloadServer()
	get := func(query string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		d.srv.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/download"+query, nil))
		return rec
	}
	rec := get("?bytes=100000")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, 100000, rec.Body.Len())
	for _, bad := range []string{"", "?bytes=0", "?bytes=-1", "?bytes=100000001", "?bytes=x"} {
		assert.Equal(t, http.StatusBadRequest, get(bad).Code, bad)
	}
	for range maxDownloads {
		d.slots <- struct{}{}
	}
	assert.Equal(t, http.StatusServiceUnavailable, get("?bytes=1").Code)
	for range maxDownloads {
		<-d.slots
	}

	lo := netip.MustParseAddr("127.0.0.1")
	d.Sync([]netip.Addr{lo, netip.MustParseAddr("203.0.113.1")}) // the second is not ours: retried
	resp, err := http.Get("http://127.0.0.1:51999/download?bytes=5")
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	assert.Len(t, body, 5)
	assert.Len(t, d.listeners, 1)
	d.Sync(nil)
	assert.Empty(t, d.listeners)
}
