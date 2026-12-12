//go:build !windows

package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"
)

// runService runs in the foreground; systemd is the service manager (deploy/ha/clients/wgp-client.service).
func runService(run func(context.Context) error) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx)
}

var errNoInstall = errors.New("install and uninstall are for Windows; on Linux use deploy/ha/clients/wgp-client.service")

func installService(string) error { return errNoInstall }
func uninstallService() error     { return errNoInstall }
