//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"github.com/h44z/wg-portal/pkg/wgpclient"
)

// runService runs in the foreground; systemd is the service manager (deploy/ha/clients/wgp-client.service).
func runService(_ string, run func(context.Context) error) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx)
}

var errNoInstall = errors.New("install and uninstall are for Windows; on Linux use deploy/ha/clients/wgp-client.service")

func installService(string, string) error { return errNoInstall }
func uninstallService() error             { return errNoInstall }

// startService and stopService: the unit stays installed; disabled, it stays down after a reboot.
func startService() error { return systemctl("enable", "--now", "wgp-client") }
func stopService() error  { return systemctl("disable", "--now", "wgp-client") }

// setTransport writes the strategy into the config and restarts a running service.
func setTransport(configPath, name string) error {
	if err := wgpclient.WriteStrategy(configPath, name); err != nil {
		return err
	}
	return systemctl("try-restart", "wgp-client")
}

func systemctl(args ...string) error {
	if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl %v: %w: %s", args, err, out)
	}
	return nil
}
