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

	"github.com/h44z/wg-portal/pkg/clientapi"
	"github.com/h44z/wg-portal/pkg/wgpclient"
)

// version is set at build time: -ldflags "-X main.version=..."
var version = "dev"

const usage = `usage: wgp-client <command> [--config <config>] [--coordinator <url>]

  --config       a WireGuard config. Without the "# wgp-coordinator" lines it is a plain tunnel: the config's
                 endpoint, no failover, no exits. Without the flag: the installed one, /etc/wgp-client/wgp.conf.
  --coordinator  make a plain config managed: the wg-portal URL (https://...). Its key is fetched and the
                 coordinator lines are written into the config, once; later commands do not need the flag.

commands:
  run                          the service: the tunnel wgp0 with jumper failover, or exit mode
  poll                         ask the coordinator for the current configuration and print it
  exits                        list the exits: tunnel IP, the address they leave from, health, default, yours
  exit-set <exit|none|default> choose the exit (its name or peer id, "none" for split tunnel, or the default)
  transport-set <plain|awg|tls> how to reach the jumpers: plain WireGuard, AmneziaWG for networks that block it, or
                               WebSocket over TLS for networks that block UDP (as root, restarts the service)
  start                        start the systemd unit "wgp-client", which runs the installed config, also at boot
  stop                         stop it, removing the tunnel; it stays stopped after a reboot

This is the Linux client. The Windows one is InnoAccess, with innoaccess-cli.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	configPath := fs.String("config", "/etc/wgp-client/wgp.conf", "WireGuard config, managed or plain")
	coordinator := fs.String("coordinator", "", "make a plain config managed: the wg-portal URL")
	_ = fs.Parse(os.Args[2:])

	if err := run(cmd, *configPath, *coordinator, fs.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "wgp-client:", err)
		os.Exit(1)
	}
}

func run(cmd, configPath, coordinatorUrl string, args []string) error {
	if len(args) != map[string]int{"exit-set": 1, "transport-set": 1}[cmd] {
		return fmt.Errorf("%s: wrong number of arguments\n%s", cmd, usage)
	}
	switch cmd {
	case "run": // the config is read inside, so a service logs its errors
		return runService(func(ctx context.Context) error {
			cfg, err := readConfig(configPath, coordinatorUrl)
			if err != nil {
				return err
			}
			return wgpclient.Run(ctx, cfg, version, wgpclient.Hooks{})
		})
	case "start":
		return startService()
	case "stop":
		return stopService()
	case "transport-set":
		return setTransport(configPath, args[0])
	case "poll", "exits", "exit-set":
	default:
		return fmt.Errorf("unknown command %q\n%s", cmd, usage)
	}

	p, err := coordinatorCall(cmd, configPath, coordinatorUrl, args)
	if err != nil {
		return err
	}
	if cmd == "exits" {
		return printExits(p.Exits, p.AssignedExit)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(p)
}

// coordinatorCall polls, or sets the exit for exit-set.
func coordinatorCall(cmd, configPath, coordinatorUrl string, args []string) (*clientapi.PollResponse, error) {
	cfg, err := readConfig(configPath, coordinatorUrl)
	if err != nil {
		return nil, err
	}
	coordinator, err := wgpclient.NewCoordinator(cfg)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if cmd == "exit-set" {
		return wgpclient.ChooseExit(ctx, coordinator, version, args[0])
	}
	return coordinator.Poll(ctx, version)
}

func or(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

// printExits prints the exits of a poll answer as a table, then which one this client uses.
func printExits(exits []clientapi.Exit, assigned string) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "EXIT\tTUNNEL IP\tLEAVES FROM\tHEALTHY\t")
	yours := "the default (none set: split tunnel)"
	for _, e := range exits {
		var notes []string
		if e.IsDefault {
			notes = append(notes, "default")
			if assigned == "" {
				yours = "the default, " + e.Name
			}
		}
		if e.PeerId == assigned {
			notes, yours = append(notes, "yours"), e.Name
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%v\t%s\n", e.Name, e.TunnelIp, or(e.EgressIp, "-"), e.Healthy, strings.Join(notes, ", "))
	}
	if assigned == clientapi.ExitNone {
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
