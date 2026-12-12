// wgp-client is the managed WireGuard client of wg-portal (docs/design/jumpers.md).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/h44z/wg-portal/internal/clientapi"
	"github.com/h44z/wg-portal/internal/wgpclient"
)

// version is set at build time: -ldflags "-X main.version=..."
var version = "dev"

const usage = `usage: wgp-client <command> --config <managed config>

commands:
  run                          the service (Linux): the tunnel wgp0 with jumper failover, or exit mode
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
	if configPath == "" {
		return fmt.Errorf("--config is required\n%s", usage)
	}
	f, err := os.Open(configPath)
	if err != nil {
		return err
	}
	cfg, err := wgpclient.ParseConfig(f)
	_ = f.Close()
	if err != nil {
		return err
	}
	if cmd == "run" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return wgpclient.Run(ctx, cfg, version)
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
