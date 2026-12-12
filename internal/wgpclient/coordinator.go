package wgpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/h44z/wg-portal/internal/clientapi"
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
		return nil, errors.New("not a managed config: the # wgp-coordinator lines are missing, download it again")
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
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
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
	c.http = &http.Client{Transport: transport, Timeout: 15 * time.Second}
}

func (c *Coordinator) Poll(ctx context.Context, version string) (*clientapi.PollResponse, error) {
	var resp clientapi.PollResponse
	return &resp, c.call(ctx, http.MethodPost, "/api/v1/client/poll", clientapi.PollRequest{Version: version}, &resp)
}

func (c *Coordinator) SetExit(ctx context.Context, exit string) (*clientapi.PollResponse, error) {
	var resp clientapi.PollResponse
	return &resp, c.call(ctx, http.MethodPut, "/api/v1/client/exit", clientapi.SetExitRequest{Exit: exit}, &resp)
}

// call sends a signed request; on a signed "stale timestamp" answer it adopts the coordinator's clock and retries once.
func (c *Coordinator) call(ctx context.Context, method, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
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
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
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
