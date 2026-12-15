//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Microsoft/go-winio"
	"github.com/stretchr/testify/require"
)

// callerIsAdmin over a real pipe agrees with whoami on whether this account holds Administrators (S-1-5-32-544).
func TestCallerIsAdmin(t *testing.T) {
	out, err := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "whoami.exe"), "/groups").Output()
	require.NoError(t, err)
	want := strings.Contains(string(out), "S-1-5-32-544")

	path := `\\.\pipe\wgp-client-test-` + t.Name()
	l, err := winio.ListenPipe(path, nil)
	require.NoError(t, err)
	defer l.Close()
	got := make(chan bool, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			got <- false
			return
		}
		defer conn.Close()
		got <- callerIsAdmin(conn)
	}()
	conn, err := winio.DialPipe(path, nil)
	require.NoError(t, err)
	defer conn.Close()
	require.Equal(t, want, <-got)
	t.Logf("administrator account: %v", want)
}
