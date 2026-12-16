package wgpclient

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const plainConf = `[Interface]
PrivateKey = cHJpdmF0ZXByaXZhdGVwcml2YXRlcHJpdmF0ZTAwMDA=
Address = 10.11.12.5/32

[Peer]
PublicKey = c2VydmVyc2VydmVyc2VydmVyc2VydmVyc2VydmVyMDA=
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0
`

// ask sends req to s over an in-memory pipe: unbuffered, like the named pipe the CLI and the tray use. The caller
// is not an administrator.
func ask(t *testing.T, s *Service, req Request) (*Response, error) { return askAs(t, s, req, false) }

func askAs(t *testing.T, s *Service, req Request, admin bool) (*Response, error) {
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		defer server.Close()
		assert.NoError(t, s.Answer(context.Background(), server, func() bool { return admin }))
	}()
	return Ask(client, req)
}

func TestService(t *testing.T) {
	dir := t.TempDir()
	s, err := NewService(dir, "test", "")
	require.NoError(t, err)

	_, err = ask(t, s, Request{Cmd: "import", Name: `..\evil`, Content: plainConf})
	assert.ErrorContains(t, err, "invalid config name")
	_, err = ask(t, s, Request{Cmd: "import", Name: "bad", Content: "[Interface]\n"})
	assert.ErrorContains(t, err, "not a WireGuard client config")
	_, err = ask(t, s, Request{Cmd: "connect"})
	assert.ErrorContains(t, err, "no config")

	for _, name := range []string{"home", "work"} {
		_, err = ask(t, s, Request{Cmd: "import", Name: name, Content: plainConf})
		require.NoError(t, err)
	}
	resp, err := ask(t, s, Request{Cmd: "list"})
	require.NoError(t, err)
	assert.Equal(t, []ConfigInfo{{Name: "home", Endpoint: "vpn.example.com:51820", Active: true},
		{Name: "work", Endpoint: "vpn.example.com:51820"}}, resp.Configs, "the first import becomes active")
	raw, _ := json.Marshal(resp)
	assert.NotContains(t, string(raw), "cHJpdmF0ZX", "no private key over the pipe")

	// export: the whole file, for administrator accounts only
	_, err = ask(t, s, Request{Cmd: "export", Name: "home"})
	assert.ErrorContains(t, err, "only an administrator account")
	resp, err = askAs(t, s, Request{Cmd: "export", Name: "home"}, true)
	require.NoError(t, err)
	assert.Equal(t, plainConf, resp.Content)
	_, err = askAs(t, s, Request{Cmd: "export", Name: `..\settings`}, true)
	assert.ErrorContains(t, err, "invalid config name")

	// a failed import keeps the config it would replace
	_, err = ask(t, s, Request{Cmd: "import", Name: "work", Content: plainConf, Coordinator: "ftp://x"})
	assert.ErrorContains(t, err, "not an http(s) URL")
	got, err := os.ReadFile(filepath.Join(dir, "configs", "work.conf"))
	require.NoError(t, err)
	assert.Equal(t, plainConf, string(got))
	leftovers, _ := filepath.Glob(filepath.Join(dir, "configs", "*.new"))
	assert.Empty(t, leftovers)

	// connect and disconnect are kept over a restart
	_, err = ask(t, s, Request{Cmd: "connect", Name: "work"})
	require.NoError(t, err)
	s, err = NewService(dir, "test", "")
	require.NoError(t, err)
	resp, err = ask(t, s, Request{Cmd: "status"})
	require.NoError(t, err)
	assert.Equal(t, &Status{Config: "work", Connected: true}, resp.Status)
	_, err = ask(t, s, Request{Cmd: "disconnect"})
	require.NoError(t, err)
	s, err = NewService(dir, "test", "")
	require.NoError(t, err)
	assert.Equal(t, &Status{Config: "work"}, s.Status())

	_, err = ask(t, s, Request{Cmd: "poll"})
	assert.ErrorContains(t, err, "not a managed config")

	_, err = ask(t, s, Request{Cmd: "remove", Name: "work"})
	require.NoError(t, err)
	assert.Equal(t, &Status{}, s.Status(), "removing the active config leaves none active")
	_, err = ask(t, s, Request{Cmd: "remove", Name: "work"})
	assert.ErrorContains(t, err, `no config "work"`)
}

func TestServiceLog(t *testing.T) {
	dir := t.TempDir()
	s, err := NewService(dir, "test", "")
	require.NoError(t, err)
	_, err = ask(t, s, Request{Cmd: "log"})
	assert.Error(t, err, "no log yet")

	line := strings.Repeat("x", 99) + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, LogName), []byte(strings.Repeat(line, 3000)+"last\n"), 0o600))
	resp, err := ask(t, s, Request{Cmd: "log"})
	require.NoError(t, err)
	assert.LessOrEqual(t, len(resp.Content), logTail)
	assert.True(t, strings.HasPrefix(resp.Content, line), "starts at a whole line")
	assert.True(t, strings.HasSuffix(resp.Content, line+"last\n"))

	// follow: only what was added; a rotated log starts over at its end
	f, err := os.OpenFile(filepath.Join(dir, LogName), os.O_APPEND|os.O_WRONLY, 0)
	require.NoError(t, err)
	_, _ = f.WriteString("new\n")
	require.NoError(t, f.Close())
	next, err := ask(t, s, Request{Cmd: "log", Offset: resp.Offset})
	require.NoError(t, err)
	assert.Equal(t, "new\n", next.Content)
	next, err = ask(t, s, Request{Cmd: "log", Offset: next.Offset})
	require.NoError(t, err)
	assert.Empty(t, next.Content)
	require.NoError(t, os.WriteFile(filepath.Join(dir, LogName), []byte("rotated\n"), 0o600))
	next, err = ask(t, s, Request{Cmd: "log", Offset: next.Offset})
	require.NoError(t, err)
	assert.Equal(t, "rotated\n", next.Content)
}

func TestServiceImportsLegacyConfig(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "wgp.conf")
	require.NoError(t, os.WriteFile(legacy, []byte(plainConf), 0o600))
	s, err := NewService(dir, "test", legacy)
	require.NoError(t, err)
	assert.Equal(t, &Status{Config: "wgp", Connected: true}, s.Status())

	// only on the first start: a removed config does not come back
	require.NoError(t, s.Remove("wgp"))
	s, err = NewService(dir, "test", legacy)
	require.NoError(t, err)
	configs, err := s.List()
	require.NoError(t, err)
	assert.Empty(t, configs)
}
