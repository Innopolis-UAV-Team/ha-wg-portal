//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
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

// dialPipe: on Linux the service runs one config, and the commands read it directly.
func dialPipe(context.Context) (net.Conn, error) {
	return nil, errors.New("the service API (status, list, import, ...) is Windows only")
}

// startService and stopService: the unit stays installed; disabled, it stays down after a reboot.
func startService() error { return systemctl("enable", "--now", "wgp-client") }
func stopService() error  { return systemctl("disable", "--now", "wgp-client") }

func systemctl(args ...string) error {
	if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl %v: %w: %s", args, err, out)
	}
	return nil
}
