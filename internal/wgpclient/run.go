package wgpclient

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/h44z/wg-portal/internal/clientapi"
)

const pollInterval = 30 * time.Second

// StatePath is where the last verified poll answer is cached.
func StatePath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "wgp-client", "state.json")
	}
	return "/var/lib/wgp-client/state.json"
}

func loadState(path string) (*clientapi.PollResponse, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var resp clientapi.PollResponse
	return &resp, json.Unmarshal(raw, &resp)
}

func saveState(path string, resp *clientapi.PollResponse) error {
	raw, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

// Run is the service: it polls the coordinator every 30 s and applies the answer until ctx ends. Only signed
// answers are cached, so a start without the coordinator still knows the mode and the jumpers. Everything it
// configured is removed when it stops.
func Run(ctx context.Context, cfg *Config, version string) error {
	coordinator, err := NewCoordinator(cfg)
	if err != nil {
		return err
	}
	statePath := StatePath()
	current, err := loadState(statePath)
	if err != nil {
		current = nil
		slog.Info("no cached coordinator answer", "file", statePath, "error", err)
	}
	defer func() {
		if err := removeExit(); err != nil {
			slog.Warn("exit mode cleanup failed", "error", err)
		}
	}()

	mode := ""
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		pollCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		resp, err := coordinator.Poll(pollCtx, version)
		cancel()
		if err != nil {
			slog.Warn("poll failed, keeping the last known configuration", "error", err)
		} else {
			current = resp
			if err := saveState(statePath, resp); err != nil {
				slog.Warn("cannot cache the coordinator answer", "file", statePath, "error", err)
			}
			var ips []netip.Addr
			for _, s := range resp.CoordinatorIps {
				if ip, err := netip.ParseAddr(s); err == nil {
					ips = append(ips, ip)
				}
			}
			if len(ips) > 0 {
				coordinator.SetIps(ips)
			}
		}
		if current != nil {
			mode = apply(cfg, current, mode)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func apply(cfg *Config, resp *clientapi.PollResponse, prev string) string {
	if resp.Mode == clientapi.ModeExit {
		if err := applyExit(cfg, resp); err != nil {
			slog.Error("exit mode failed", "error", err)
		}
		return resp.Mode
	}
	if prev != resp.Mode { // also at start: a previous run may have left exit mode behind
		if err := removeExit(); err != nil {
			slog.Warn("exit mode cleanup failed", "error", err)
		}
		slog.Info("client mode comes in phase 5, only polling for now", "mode", resp.Mode)
	}
	return resp.Mode
}
