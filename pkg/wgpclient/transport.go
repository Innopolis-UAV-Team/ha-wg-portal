package wgpclient

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"

	"github.com/h44z/wg-portal/internal/awg"
	"github.com/h44z/wg-portal/internal/tlsws"
	"github.com/h44z/wg-portal/pkg/clientapi"
)

// ValidStrategy checks the name of a transport this client can use.
func ValidStrategy(name string) error {
	switch name {
	case clientapi.TransportPlain, clientapi.TransportAwg, clientapi.TransportTls, clientapi.TransportAuto:
		return nil
	}
	return fmt.Errorf("unknown transport %q: %s, %s, %s or %s", name, clientapi.TransportPlain, clientapi.TransportAwg,
		clientapi.TransportTls, clientapi.TransportAuto)
}

// dialTransport returns the endpoint that reaches the jumper (its plain WireGuard address and its TLS name) over t: the
// jumper itself for plain, else a processor on this host, which runs until it is closed.
func dialTransport(t clientapi.Transport, jumper netip.AddrPort, tlsHost string) (netip.AddrPort, io.Closer, error) {
	if t.Kind == clientapi.TransportPlain {
		return jumper, nil, nil
	}
	if t.Port < 1 || t.Port > 65535 {
		return netip.AddrPort{}, nil, fmt.Errorf("invalid port %d", t.Port)
	}
	addr := netip.AddrPortFrom(jumper.Addr(), uint16(t.Port))
	switch t.Kind {
	case clientapi.TransportAwg:
		p, err := awg.Parse(t.Awg)
		if err != nil {
			return netip.AddrPort{}, nil, fmt.Errorf("AmneziaWG profile: %w", err)
		}
		c, err := awg.Dial(p, addr)
		if err != nil {
			return netip.AddrPort{}, nil, err
		}
		return c.Addr(), c, nil
	case clientapi.TransportTls:
		if tlsHost == "" {
			return netip.AddrPort{}, nil, errors.New("this jumper has no TLS host name")
		}
		c, err := tlsws.Dial(tlsHost, t.Path, addr, nil)
		if err != nil {
			return netip.AddrPort{}, nil, err
		}
		return c.Addr(), c, nil
	}
	return netip.AddrPort{}, nil, errors.New("this client does not know the transport " + t.Kind)
}

// WriteStrategy puts the strategy into the config at path, as its "# wgp-strategy" line.
func WriteStrategy(path, name string) error {
	if err := ValidStrategy(name); err != nil {
		return err
	}
	return writeSetting(path, "strategy", name)
}

// WriteShareStats turns sharing the connection quality on or off in the config at path, as its "# wgp-stats" line. Show
// the user StatsDisclaimer first.
func WriteShareStats(path string, on bool) error {
	return writeSetting(path, "stats", map[bool]string{true: "on", false: "off"}[on])
}

// writeSetting puts "# wgp-<key> = <value>" into the config at path, in place of an earlier one.
func writeSetting(path, key, value string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# wgp-%s = %s\n", key, value)
	for line := range strings.Lines(string(raw)) {
		if !strings.HasPrefix(strings.TrimSpace(line), "# wgp-"+key) {
			b.WriteString(line)
		}
	}
	tmp := path + ".new" // the config holds the private key: never leave a half-written one
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
