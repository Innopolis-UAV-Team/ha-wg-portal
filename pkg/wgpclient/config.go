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
)

// Config is a managed config: a wg-quick config plus the "# wgp-*" coordinator lines.
type Config struct {
	PrivateKey string
	Addresses  []netip.Prefix
	Dns        []string
	Mtu        string

	PeerPublicKey    string
	PeerPresharedKey string
	PeerEndpoint     string
	PeerAllowedIps   []netip.Prefix
	PeerKeepalive    string

	Coordinator    string       // base URL, e.g. https://portal.example.com
	CoordinatorIps []netip.Addr // pinned addresses of the coordinator
	CoordinatorKey string       // base64 X25519 public key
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
