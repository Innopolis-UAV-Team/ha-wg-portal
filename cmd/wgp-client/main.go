// wgp-client is the managed WireGuard client of wg-portal (docs/design/jumpers.md).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/h44z/wg-portal/internal/clientapi"
	"github.com/h44z/wg-portal/internal/wgpclient"
)

// version is set at build time: -ldflags "-X main.version=..."
var version = "dev"

const usage = `usage: wgp-client <command> [--config <config>] [--coordinator <url>]

  --config       a WireGuard config; default: the installed one (%ProgramData%\wgp-client\wgp.conf on Windows,
                 /etc/wgp-client/wgp.conf on Linux). Without the "# wgp-coordinator" lines it is a plain tunnel:
                 the config's endpoint, no failover, no exits.
  --coordinator  make a plain config managed: the wg-portal URL (https://...). Its key is fetched and the
                 coordinator lines are written into the config, once; later commands do not need the flag.

commands:
  run                          the service: the tunnel wgp0 with jumper failover, or exit mode (Linux only)
  install                      Windows: install and start the service "wgp-client" (run as administrator)
  uninstall                    Windows: stop the service, remove wgp0 and the service
  start                        start the service and start it at boot again (no --config)
  stop                         stop the service, removing the tunnel; it stays stopped after a reboot (no --config)
  exits                        list the exits: tunnel IP, the address they leave from, health, default, yours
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
	configPath := fs.String("config", wgpclient.DefaultConfigPath(), "WireGuard config, managed or plain")
	coordinator := fs.String("coordinator", "", "make a plain config managed: the wg-portal URL")
	_ = fs.Parse(os.Args[2:])

	if err := run(cmd, *configPath, *coordinator, fs.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "wgp-client:", err)
		os.Exit(1)
	}
}

func run(cmd, configPath, coordinatorUrl string, args []string) error {
	switch cmd {
	case "run": // the config is read inside, so a service logs its errors
		return runService(func(ctx context.Context) error {
			cfg, err := readConfig(configPath, coordinatorUrl)
			if err != nil {
				return err
			}
			return wgpclient.Run(ctx, cfg, version)
		})
	case "install":
		if _, err := readConfig(configPath, coordinatorUrl); err != nil {
			return err
		}
		return installService(configPath)
	case "uninstall":
		return uninstallService()
	case "start":
		return startService()
	case "stop":
		return stopService()
	}
	cfg, err := readConfig(configPath, coordinatorUrl)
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
	case "exits":
		p, err := coordinator.Poll(ctx, version)
		if err != nil {
			return err
		}
		return printExits(p)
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

// printExits prints the exits of a poll answer as a table, then which one this client uses.
func printExits(p *clientapi.PollResponse) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "EXIT\tTUNNEL IP\tLEAVES FROM\tHEALTHY\t")
	yours := "the default (none set: split tunnel)"
	for _, e := range p.Exits {
		var notes []string
		if e.IsDefault {
			notes = append(notes, "default")
			if p.AssignedExit == "" {
				yours = "the default, " + e.Name
			}
		}
		if e.PeerId == p.AssignedExit {
			notes, yours = append(notes, "yours"), e.Name
		}
		egress := e.EgressIp
		if egress == "" {
			egress = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%v\t%s\n", e.Name, e.TunnelIp, egress, e.Healthy, strings.Join(notes, ", "))
	}
	if p.AssignedExit == clientapi.ExitNone {
		yours = "none (split tunnel)"
	}
	if err := w.Flush(); err != nil {
		return err
	}
	_, err := fmt.Printf("\nyour exit: %s\n", yours)
	return err
}

func readConfig(path, coordinatorUrl string) (*wgpclient.Config, error) {
	if coordinatorUrl != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return wgpclient.Manage(ctx, path, coordinatorUrl)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return wgpclient.ParseConfig(f)
}
