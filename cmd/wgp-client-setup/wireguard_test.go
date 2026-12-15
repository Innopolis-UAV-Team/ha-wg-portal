//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The signer check against files on this machine: WireGuard's own exe passes, a file signed by someone else and an
// unsigned file fail.
func TestVerifySigner(t *testing.T) {
	pf := os.Getenv("ProgramFiles")
	for _, c := range []struct {
		path, err string
	}{
		{filepath.Join(pf, "WireGuard", "wireguard.exe"), ""},
		{filepath.Join(pf, "Git", "bin", "git.exe"), "signed by"},
		{filepath.Join(pf, "Go", "bin", "go.exe"), "no valid signature"},
	} {
		if _, err := os.Stat(c.path); err != nil {
			t.Logf("skip %s: %v", c.path, err)
			continue
		}
		err := verifySigner(c.path, wireguardSigner)
		if c.err == "" && err != nil || c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%s: %v, want %q", c.path, err, c.err)
		}
	}
}
