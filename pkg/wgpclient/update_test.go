package wgpclient

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReleaseNewer(t *testing.T) {
	r := &Release{Version: "v1.2.0"}
	assert.True(t, r.Newer("v1.1.9"))
	assert.True(t, r.Newer("6ab9aff-dev"), "a local build takes any release")
	assert.False(t, r.Newer("v1.2.0"))
	assert.False(t, r.Newer("v1.10.0"))
	assert.False(t, (&Release{Version: "latest"}).Newer("v1.0.0"))
}

// SignRelease, then LatestRelease and DownloadRelease from a server like the bucket; a changed file is refused.
func TestReleaseRoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	bucket := t.TempDir()
	setup := filepath.Join(bucket, "wgp-client-setup.exe")
	require.NoError(t, os.WriteFile(setup, []byte("the setup"), 0o600))
	assert.ErrorContains(t, SignRelease(priv.Seed(), "latest", setup), "not a release version")
	require.NoError(t, SignRelease(priv.Seed(), "v1.2.0", setup))

	srv := httptest.NewServer(http.FileServer(http.Dir(bucket)))
	defer srv.Close()
	base, key := srv.URL+"/", base64.StdEncoding.EncodeToString(pub)
	r, err := LatestRelease(context.Background(), base)
	require.NoError(t, err)
	assert.Equal(t, "v1.2.0", r.Version)
	assert.Equal(t, "wgp-client-setup.exe", r.File)

	dir := t.TempDir()
	var done, total int64
	path, err := DownloadRelease(context.Background(), base, r, key, dir, func(d, n int64) { done, total = d, n })
	require.NoError(t, err)
	got, _ := os.ReadFile(path)
	assert.Equal(t, "the setup", string(got))
	assert.Equal(t, []int64{9, 9}, []int64{done, total}, "progress reaches the size")

	require.NoError(t, os.WriteFile(setup, []byte("a changed setup"), 0o600))
	_, err = DownloadRelease(context.Background(), base, r, key, t.TempDir(), nil)
	assert.ErrorContains(t, err, "signature does not match")
	other, _, _ := ed25519.GenerateKey(nil)
	_, err = DownloadRelease(context.Background(), base, r, base64.StdEncoding.EncodeToString(other), t.TempDir(), nil)
	assert.ErrorContains(t, err, "signature does not match")
}
