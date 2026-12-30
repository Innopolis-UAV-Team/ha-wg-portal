package wgpclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

// Coordinator talks to the coordinator client API. It dials the pinned IPs only (the URL host is kept for TLS),
// so neither DNS nor this VPN is involved, and it trusts an answer only if its signature checks out.
type Coordinator struct {
	base   *url.URL
	peer   string // our public key
	k      []byte
	http   *http.Client
	offset time.Duration // coordinator clock minus ours, learned from a signed answer
	now    func() time.Time
}

func NewCoordinator(cfg *Config) (*Coordinator, error) {
	if !cfg.Managed() {
		return nil, errors.New("not a managed config: the # wgp-coordinator lines are missing; download it again, " +
			"or add them with --coordinator <url>")
	}
	base, err := url.Parse(cfg.Coordinator)
	if err != nil {
		return nil, fmt.Errorf("wgp-coordinator: %w", err)
	}
	peer, err := cfg.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	k, err := clientapi.DeriveKey(cfg.PrivateKey, cfg.CoordinatorKey)
	if err != nil {
		return nil, fmt.Errorf("wgp-coordinator-key: %w", err)
	}
	c := &Coordinator{base: base, peer: peer, k: k, now: time.Now}
	c.SetIps(cfg.CoordinatorIps)
	return c, nil
}

// SetIps replaces the pinned coordinator addresses (the poll answer carries the current ones). Without any, the
// URL host is resolved normally.
func (c *Coordinator) SetIps(ips []netip.Addr) {
	port := c.base.Port()
	if port == "" {
		port = map[bool]string{true: "443", false: "80"}[c.base.Scheme == "https"]
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	dialOnce := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialer := &net.Dialer{Timeout: dialTimeout}
		if len(ips) == 0 {
			return dialer.DialContext(ctx, network, addr)
		}
		var errs []error
		for _, ip := range ips {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			errs = append(errs, err)
		}
		return nil, errors.Join(errs...)
	}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return redial(ctx, func() (net.Conn, error) { return dialOnce(ctx, network, addr) })
	}
	c.http = &http.Client{Transport: transport, Timeout: 15 * time.Second}
}

const (
	dialTimeout = 3 * time.Second  // a connection that works is up in well under 1 s
	dialFor     = 15 * time.Second // the redials' own deadline: http.Transport detaches dials from the request
)

// redial dials again while dials time out, each time a new socket: a path that drops whole connections (by flow
// hash, seen between Russia and some addresses) lets a new source port through. Other errors return at once.
func redial(ctx context.Context, dial func() (net.Conn, error)) (net.Conn, error) {
	start := time.Now()
	for {
		conn, err := dial()
		if err == nil || !timedOut(err) || time.Since(start) >= dialFor || ctx.Err() != nil {
			return conn, err
		}
	}
}

// timedOut: err, or any of the errors joined in it (one per pinned coordinator IP), is a timeout.
func timedOut(err error) bool {
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		return slices.ContainsFunc(j.Unwrap(), timedOut)
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// Manage makes the plain config at path a managed one, see ManageText.
func Manage(ctx context.Context, path, base string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	managed, err := ManageText(ctx, string(raw), base)
	if err != nil {
		return nil, err
	}
	if managed != string(raw) {
		if err := os.WriteFile(path, []byte(managed), 0o600); err != nil { // keeps an existing file's mode
			return nil, err
		}
		slog.Info("the config is now managed", "config", path, "coordinator", base)
	}
	return ParseConfig(strings.NewReader(managed))
}

// ManageText makes a plain config a managed one: it asks the coordinator at base for its public key
// (GET /api/v1/client/key, trusting TLS like the web UI does) and puts the coordinator lines in front. base may lack
// its https://. A config that already names this coordinator is returned as it is.
func ManageText(ctx context.Context, config, base string) (string, error) {
	base = strings.TrimSpace(base)
	if !strings.Contains(base, "://") {
		base = "https://" + base
	}
	base = strings.TrimRight(base, "/")
	if u, err := url.Parse(base); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", fmt.Errorf("coordinator %q: not an http(s) URL", base)
	}
	cfg, err := ParseConfig(strings.NewReader(config))
	if err != nil {
		return "", err
	}
	if cfg.Managed() {
		if cfg.Coordinator != base {
			return "", fmt.Errorf("the config is already managed by %s", cfg.Coordinator)
		}
		return config, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/v1/client/key", nil)
	if err != nil {
		return "", err
	}
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var k clientapi.KeyResponse
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&k) != nil {
		return "", fmt.Errorf("%s is no wg-portal coordinator (GET /api/v1/client/key: %s)", base, resp.Status)
	}
	if b, err := base64.StdEncoding.DecodeString(k.Key); err != nil || len(b) != 32 {
		return "", fmt.Errorf("%s answered an invalid key %q", base, k.Key)
	}
	lines := "# Managed client settings, ignored by wg-quick\n# wgp-coordinator = " + base + "\n"
	for _, ip := range k.Ips {
		if _, err := netip.ParseAddr(ip); err != nil {
			return "", fmt.Errorf("%s answered an invalid address %q", base, ip)
		}
		lines += "# wgp-coordinator-ip = " + ip + "\n"
	}
	return lines + "# wgp-coordinator-key = " + k.Key + "\n\n" + config, nil
}

func (c *Coordinator) Poll(ctx context.Context, version string) (*clientapi.PollResponse, error) {
	return c.poll(ctx, version, nil)
}

func (c *Coordinator) poll(ctx context.Context, version string, stats *clientapi.Stats) (*clientapi.PollResponse, error) {
	var resp clientapi.PollResponse
	return &resp, c.call(ctx, http.MethodPost, "/api/v1/client/poll",
		clientapi.PollRequest{Version: version, Stats: stats}, &resp)
}

// ChooseExit sets the exit: its name or peer id, "none" for split tunnel, or "default".
func ChooseExit(ctx context.Context, c *Coordinator, version, exit string) (*clientapi.PollResponse, error) {
	switch exit {
	case "default":
		exit = ""
	case clientapi.ExitNone:
	default:
		p, err := c.Poll(ctx, version)
		if err != nil {
			return nil, err
		}
		if exit, err = ExitId(p, exit); err != nil {
			return nil, err
		}
	}
	return c.SetExit(ctx, exit)
}

func (c *Coordinator) SetExit(ctx context.Context, exit string) (*clientapi.PollResponse, error) {
	var resp clientapi.PollResponse
	return &resp, c.call(ctx, http.MethodPut, "/api/v1/client/exit", clientapi.SetExitRequest{Exit: exit}, &resp)
}

// ChooseJumper sets the node the client prefers: a node id, or "any". The client moves there with the answer.
func ChooseJumper(ctx context.Context, c *Coordinator, jumper string) (*clientapi.PollResponse, error) {
	if jumper == "any" {
		jumper = ""
	}
	var resp clientapi.PollResponse
	return &resp, c.call(ctx, http.MethodPut, "/api/v1/client/jumper", clientapi.SetJumperRequest{Jumper: jumper},
		&resp)
}

// call sends a signed request; on a signed "stale timestamp" answer it adopts the coordinator's clock and retries once.
func (c *Coordinator) call(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	if in != nil { // a GET has no body
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	for attempt := 0; ; attempt++ {
		status, respBody, serverTs, err := c.do(ctx, method, path, body)
		if err != nil {
			return err
		}
		if status == http.StatusUnauthorized && serverTs != 0 && attempt == 0 {
			c.offset = time.Unix(serverTs, 0).Sub(c.now())
			continue
		}
		if status != http.StatusOK {
			var e struct{ Message string }
			_ = json.Unmarshal(respBody, &e)
			return fmt.Errorf("coordinator: %s %s: %d %s", method, path, status, e.Message)
		}
		return json.Unmarshal(respBody, out)
	}
}

// do returns the signed server time of the answer, or 0 for an unsigned one (never trusted beyond its status).
func (c *Coordinator) do(ctx context.Context, method, path string, body []byte) (int, []byte, int64, error) {
	fullPath := c.base.Path + path
	header, sig := clientapi.SignRequest(c.k, c.peer, method, fullPath, c.now().Add(c.offset).Unix(), body)
	req, err := http.NewRequestWithContext(ctx, method, c.base.JoinPath(path).String(), bytes.NewReader(body))
	if err != nil {
		return 0, nil, 0, err
	}
	req.Header.Set("Authorization", header)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, 0, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return 0, nil, 0, err
	}
	ts, err := clientapi.VerifyResponse(c.k, sig, resp.Header.Get(clientapi.HeaderResponseSig), respBody)
	if err != nil {
		if resp.StatusCode == http.StatusOK {
			return 0, nil, 0, fmt.Errorf("coordinator answer rejected (%w): wrong coordinator key or tampered", err)
		}
		return resp.StatusCode, respBody, 0, nil
	}
	return resp.StatusCode, respBody, ts, nil
}

// ExitId finds the exit named nameOrId (its peer name or peer id) in a poll answer.
func ExitId(resp *clientapi.PollResponse, nameOrId string) (string, error) {
	var names []string
	for _, e := range resp.Exits {
		if e.PeerId == nameOrId || e.Name == nameOrId {
			return e.PeerId, nil
		}
		names = append(names, e.Name)
	}
	return "", fmt.Errorf("no exit %q; the exits are: %v", nameOrId, names)
}
