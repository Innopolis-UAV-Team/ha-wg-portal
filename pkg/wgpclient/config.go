// Package wgpclient is the managed client (cmd/wgp-client), see docs/design/jumpers.md.
package wgpclient

import (
	"bufio"
	"crypto/ecdh"
	"encoding/base64"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

// Config is a managed config: a wg-quick config plus the "# wgp-*" coordinator lines.
type Config struct {
	PrivateKey string
	Addresses  []netip.Prefix
	Dns        []string
	Mtu        string

	// wg-quick hooks, run by bash on Linux only (%i is the interface): a config is root-owned there, while on Windows
	// it comes from a download and the service runs as SYSTEM
	PreUp, PostUp, PreDown, PostDown []string

	PeerPublicKey    string
	PeerPresharedKey string
	PeerEndpoint     string
	PeerAllowedIps   []netip.Prefix
	PeerKeepalive    string

	Coordinator    string       // base URL, e.g. https://portal.example.com
	CoordinatorIps []netip.Addr // pinned addresses of the coordinator
	CoordinatorKey string       // base64 X25519 public key

	// before the first poll, which may be blocked as well; the poll answer replaces them
	Jumpers    []clientapi.Jumper
	JumperIp   string // their tunnel address, for the health pings
	Transports []clientapi.Transport
	Strategy   string     // the transport to use, written by transport-set; "" = plain
	ShareStats bool       // "# wgp-stats = on": the user shares the connection quality (StatsDisclaimer)
	Direct     UserDirect // "# wgp-direct = <domain, IP or CIDR>", "# wgp-direct-app = <path>", "# wgp-direct-list = off"
}

// PublicKey returns the public key of the config's private key.
func (c *Config) PublicKey() (string, error) {
	raw, err := base64.StdEncoding.DecodeString(c.PrivateKey)
	if err != nil {
		return "", err
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

// ParseConfig reads a managed config. Only the first [Peer] is used: wg-portal configs have exactly one.
func ParseConfig(r io.Reader) (*Config, error) {
	c := &Config{}
	section := ""
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if rest, ok := strings.CutPrefix(line, "# wgp-"); ok {
			k, v, _ := strings.Cut(rest, "=")
			k, v = strings.TrimSpace(k), strings.TrimSpace(v)
			switch k {
			case "coordinator":
				c.Coordinator = strings.TrimRight(v, "/")
			case "coordinator-ip":
				ip, err := netip.ParseAddr(v)
				if err != nil {
					return nil, fmt.Errorf("wgp-coordinator-ip %q: %w", v, err)
				}
				c.CoordinatorIps = append(c.CoordinatorIps, ip)
			case "coordinator-key":
				c.CoordinatorKey = v
			case "jumper":
				f := strings.Fields(v) // <node id> <ip>:<port> <TLS host or -> [<extra ip>,...]
				if len(f) < 2 {
					return nil, fmt.Errorf("wgp-jumper %q: want <node id> <ip>:<port>", v)
				}
				ap, err := netip.ParseAddrPort(f[1])
				if err != nil {
					return nil, fmt.Errorf("wgp-jumper %q: %w", v, err)
				}
				j := clientapi.Jumper{NodeId: f[0], Ip: ap.Addr().String(), Port: int(ap.Port())}
				if len(f) > 2 && f[2] != "-" {
					j.TlsHost = f[2]
				}
				if len(f) > 3 {
					for _, s := range strings.Split(f[3], ",") {
						if _, err := netip.ParseAddr(s); err != nil {
							return nil, fmt.Errorf("wgp-jumper %q: %w", v, err)
						}
						j.ExtraIps = append(j.ExtraIps, s)
					}
				}
				c.Jumpers = append(c.Jumpers, j)
			case "jumper-ip":
				c.JumperIp = v
			case "transport":
				t, err := clientapi.ParseTransport(v)
				if err != nil {
					return nil, fmt.Errorf("wgp-transport: %w", err)
				}
				c.Transports = append(c.Transports, t)
			case "strategy":
				c.Strategy = v
			case "stats":
				c.ShareStats = v == "on"
			case "direct": // checked where they are used: a wrong one must not stop the VPN
				c.Direct.Entries = append(c.Direct.Entries, v)
			case "direct-app":
				c.Direct.Apps = append(c.Direct.Apps, v)
			case "direct-list":
				c.Direct.IgnoreAdmin = v == "off"
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if section == "peer" && strings.EqualFold(line, "[Peer]") {
				break // a second peer: ignore the rest
			}
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		var err error
		switch section + "." + k {
		case "interface.privatekey":
			c.PrivateKey = v
		case "interface.address":
			c.Addresses, err = parsePrefixes(v)
		case "interface.dns":
			c.Dns = splitList(v)
		case "interface.mtu":
			c.Mtu = v
		case "interface.preup":
			c.PreUp = append(c.PreUp, v)
		case "interface.postup":
			c.PostUp = append(c.PostUp, v)
		case "interface.predown":
			c.PreDown = append(c.PreDown, v)
		case "interface.postdown":
			c.PostDown = append(c.PostDown, v)
		case "peer.publickey":
			c.PeerPublicKey = v
		case "peer.presharedkey":
			c.PeerPresharedKey = v
		case "peer.endpoint":
			c.PeerEndpoint = v
		case "peer.allowedips":
			c.PeerAllowedIps, err = parsePrefixes(v)
		case "peer.persistentkeepalive":
			c.PeerKeepalive = v
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if c.PrivateKey == "" || c.PeerPublicKey == "" {
		return nil, fmt.Errorf("not a WireGuard client config: PrivateKey or [Peer] PublicKey missing")
	}
	return c, nil
}

// Managed reports whether the config carries the coordinator lines.
func (c *Config) Managed() bool {
	return c.Coordinator != "" && c.CoordinatorKey != ""
}

func splitList(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func parsePrefixes(v string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range splitList(v) {
		if !strings.Contains(s, "/") {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return nil, err
			}
			s = netip.PrefixFrom(a, a.BitLen()).String()
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}
