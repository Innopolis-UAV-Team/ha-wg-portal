package wgpclient

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"golang.org/x/mod/semver"
)

// Release is version.json, next to the setup in the download storage (docs/design/wgp-client-gui.md, updates).
type Release struct {
	Version   string // the release tag, e.g. v1.2.0
	File      string // the setup's file name, next to version.json
	Signature []byte // ed25519 over the file, with the key whose public half is built into the tray
}

var releaseFile = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*\.exe$`)

// Newer reports whether r is newer than current; a build that is no release (a local build) is older than any.
func (r *Release) Newer(current string) bool {
	return semver.IsValid(r.Version) && (!semver.IsValid(current) || semver.Compare(r.Version, current) > 0)
}

// SignRelease writes version.json next to the file at path, signed with seed (an ed25519 private key seed).
func SignRelease(seed []byte, version, path string) error {
	if len(seed) != ed25519.SeedSize {
		return errors.New("the signing key is not an ed25519 seed")
	}
	if !semver.IsValid(version) {
		return fmt.Errorf("%q is not a release version (vX.Y.Z)", version)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(Release{Version: version, File: filepath.Base(path),
		Signature: ed25519.Sign(ed25519.NewKeyFromSeed(seed), data)})
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(filepath.Dir(path), "version.json"), raw, 0o644)
}

// counter calls progress after every read with the bytes read so far and the total, -1 if unknown.
type counter struct {
	r           io.Reader
	done, total int64
	progress    func(done, total int64)
}

func (c *counter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.done += int64(n)
	c.progress(c.done, c.total)
	return n, err
}

// get downloads url, at most limit bytes; progress, if not nil, follows it.
func get(ctx context.Context, url string, limit int64, progress func(done, total int64)) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	var body io.Reader = resp.Body
	if progress != nil {
		body = &counter{r: body, total: resp.ContentLength, progress: progress}
	}
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = fmt.Errorf("%s: larger than %d bytes", url, limit)
	}
	return data, err
}

// LatestRelease reads baseURL + "version.json"; baseURL ends with a slash.
func LatestRelease(ctx context.Context, baseURL string) (*Release, error) {
	data, err := get(ctx, baseURL+"version.json", 1<<16, nil)
	if err != nil {
		return nil, err
	}
	var r Release
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("version.json: %w", err)
	}
	if !semver.IsValid(r.Version) || !releaseFile.MatchString(r.File) {
		return nil, fmt.Errorf("version.json: bad version %q or file %q", r.Version, r.File)
	}
	return &r, nil
}

// DownloadRelease downloads r's setup into dir and returns its path, once its signature checks out with publicKey
// (base64). progress, if not nil, is called as the download goes, with the bytes so far and the total (-1: unknown).
func DownloadRelease(ctx context.Context, baseURL string, r *Release, publicKey, dir string,
	progress func(done, total int64)) (string, error) {
	pub, err := base64.StdEncoding.DecodeString(publicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return "", errors.New("the built-in update key is not an ed25519 public key")
	}
	data, err := get(ctx, baseURL+r.File, 256<<20, progress)
	if err != nil {
		return "", err
	}
	if !ed25519.Verify(pub, data, r.Signature) {
		return "", fmt.Errorf("%s %s: the signature does not match, not installed", r.File, r.Version)
	}
	path := filepath.Join(dir, r.File)
	return path, os.WriteFile(path, data, 0o700)
}
