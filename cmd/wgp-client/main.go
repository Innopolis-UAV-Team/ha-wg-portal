// wgp-client is the managed WireGuard client of wg-portal (docs/design/jumpers.md).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/h44z/wg-portal/internal/clientapi"
	"github.com/h44z/wg-portal/internal/wgpclient"
)

// version is set at build time: -ldflags "-X main.version=..."
var version = "dev"

const usage = `usage: wgp-client <command> --config <managed config>

commands:
  run                          the service: the tunnel wgp0 with jumper failover, or exit mode (Linux only)
  install                      Windows: install and start the service "wgp-client" (run as administrator)
  uninstall                    Windows: stop the service, remove wgp0 and the service (no --config)
  poll                         ask the coordinator for the current configuration and print it
  exit-set <exit|none|default> choose the exit (its name or peer id, "none" for split tunnel, or the default);
                               the service picks it up at its next poll (30 s)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	configPath := fs.String("config", "", "managed config (wg-quick format with # wgp-* lines)")
	_ = fs.Parse(os.Args[2:])

	if err := run(cmd, *configPath, fs.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "wgp-client:", err)
		os.Exit(1)
	}
}

func run(cmd, configPath string, args []string) error {
	switch cmd {
	case "run": // the config is read inside, so a service logs its errors
		return runService(func(ctx context.Context) error {
			cfg, err := readConfig(configPath)
			if err != nil {
				return err
			}
			return wgpclient.Run(ctx, cfg, version)
		})
	case "install":
		if _, err := readConfig(configPath); err != nil {
			return err
		}
		return installService(configPath)
	case "uninstall":
		return uninstallService()
	}
	cfg, err := readConfig(configPath)
	if err != nil {
		return err
	}
	coordinator, err := wgpclient.NewCoordinator(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var resp any
	switch cmd {
	case "poll":
		resp, err = coordinator.Poll(ctx, version)
	case "exit-set":
		if len(args) != 1 {
			return fmt.Errorf("exit-set needs one argument\n%s", usage)
		}
		exit := args[0]
		switch exit {
		case "default":
			exit = ""
		case clientapi.ExitNone:
		default:
			p, err := coordinator.Poll(ctx, version)
			if err != nil {
				return err
			}
			if exit, err = wgpclient.ExitId(p, exit); err != nil {
				return err
			}
		}
		resp, err = coordinator.SetExit(ctx, exit)
	default:
		return fmt.Errorf("unknown command %q\n%s", cmd, usage)
	}
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(resp)
}

func readConfig(path string) (*wgpclient.Config, error) {
	if path == "" {
		return nil, fmt.Errorf("--config is required\n%s", usage)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return wgpclient.ParseConfig(f)
}
