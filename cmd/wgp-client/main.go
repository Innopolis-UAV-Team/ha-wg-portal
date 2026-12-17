// wgp-client is the managed WireGuard client of wg-portal (docs/design/jumpers.md).
package main

import (
	"context"
	"encoding/json"
	"errors"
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
                 endpoint, no failover, no exits. poll, exits and exit-set without it: the service's active config
                 (Windows), else the installed one (%ProgramData%\wgp-client\wgp.conf, /etc/wgp-client/wgp.conf).
  --coordinator  make a plain config managed: the wg-portal URL (https://...). Its key is fetched and the
                 coordinator lines are written into the config, once; later commands do not need the flag.

commands:
  run                          the service: the tunnel wgp0 with jumper failover, or exit mode (Linux only)
  poll                         ask the coordinator for the current configuration and print it
  exits                        list the exits: tunnel IP, the address they leave from, health, default, yours
  exit-set <exit|none|default> choose the exit (its name or peer id, "none" for split tunnel, or the default)
  transport-set <plain|awg>    how to reach the jumpers: plain WireGuard, or AmneziaWG for networks that block it.
                               Windows: for every config; Linux: for this config (as root), restarts the service

Linux: start and stop the systemd unit "wgp-client"; it runs the config /etc/wgp-client/wgp.conf.
  start                        start the service and start it at boot again
  stop                         stop the service, removing the tunnel; it stays stopped after a reboot

Windows: the service "wgp-client" keeps several configs and runs the active one; these commands need no
administrator rights, except install, uninstall, start and stop.
  install                      install and start the service; with --config, import that config and connect it
  uninstall                    stop the service, remove wgp0 and the service (the configs stay)
  start, stop                  as on Linux; stop also stops the tray's service
  status                       the active config, connected or not, the jumper and the exits
  list                         the configs
  import <file>                store a config under its file name (replacing one of that name);
                               --coordinator makes a plain one managed
  remove <name>                delete a config
  connect [<name>]             make the config active and bring it up; it stays up after a reboot
  disconnect                   take the tunnel down; it stays down after a reboot
  log [-f]                     the end of the service's log; -f follows it until Ctrl+C
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	configPath := fs.String("config", "", "WireGuard config, managed or plain")
	coordinator := fs.String("coordinator", "", "make a plain config managed: the wg-portal URL")
	follow := fs.Bool("f", false, "log: follow the log")
	_ = fs.Parse(os.Args[2:])

	if cmd == "log" && fs.NArg() == 0 {
		followLog(*follow)
		return
	}
	if err := run(cmd, *configPath, *coordinator, fs.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "wgp-client:", err)
		os.Exit(1)
	}
}

// followLog prints the service's log; with follow it prints what is added every second, and waits out a service that
// does not answer (a restart, an update).
func followLog(follow bool) {
	var offset int64
	lastErr := ""
	for {
		resp, err := wgpclient.Call(wgpclient.Request{Cmd: "log", Offset: offset})
		switch {
		case err != nil && !follow:
			fmt.Fprintln(os.Stderr, "wgp-client:", err)
			os.Exit(1)
		case err != nil:
			if err.Error() != lastErr {
				fmt.Fprintln(os.Stderr, "wgp-client:", err, "(retrying)")
			}
			lastErr = err.Error()
		default:
			fmt.Print(resp.Content)
			offset, lastErr = resp.Offset, ""
		}
		if !follow {
			return
		}
		time.Sleep(time.Second)
	}
}

func run(cmd, configPath, coordinatorUrl string, args []string) error {
	nargs := map[string]int{"exit-set": 1, "import": 1, "remove": 1, "transport-set": 1}[cmd]
	if cmd == "connect" && len(args) <= 1 {
		nargs = len(args)
	}
	if len(args) != nargs {
		return fmt.Errorf("%s: wrong number of arguments\n%s", cmd, usage)
	}
	installed := configPath
	if installed == "" {
		installed = wgpclient.DefaultConfigPath()
	}
	switch cmd {
	case "run": // the config is read inside, so a service logs its errors
		return runService(installed, func(ctx context.Context) error {
			cfg, err := readConfig(installed, coordinatorUrl)
			if err != nil {
				return err
			}
			return wgpclient.Run(ctx, cfg, version, wgpclient.Hooks{})
		})
	case "install":
		return installService(configPath, coordinatorUrl)
	case "uninstall":
		return uninstallService()
	case "start":
		return startService()
	case "stop":
		return stopService()
	case "status":
		resp, err := wgpclient.Call(wgpclient.Request{Cmd: cmd})
		if err != nil {
			return err
		}
		return printStatus(resp.Status)
	case "list":
		resp, err := wgpclient.Call(wgpclient.Request{Cmd: cmd})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "CONFIG\tENDPOINT\tCOORDINATOR\tACTIVE")
		for _, c := range resp.Configs {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", c.Name, c.Endpoint, or(c.Coordinator, "- (plain)"),
				map[bool]string{true: "*"}[c.Active])
		}
		return w.Flush()
	case "import":
		content, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		name := wgpclient.ConfigName(args[0])
		if _, err := wgpclient.Call(wgpclient.Request{Cmd: cmd, Name: name, Content: string(content), Coordinator: coordinatorUrl}); err != nil {
			return err
		}
		fmt.Printf("imported %q; wgp-client connect %s brings it up\n", name, name)
		return nil
	case "remove", "connect", "disconnect":
		_, err := wgpclient.Call(wgpclient.Request{Cmd: cmd, Name: strings.Join(args, "")})
		return err
	case "transport-set":
		return setTransport(installed, args[0])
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

// coordinatorCall polls or sets the exit: through the service with its active config unless a config is named or
// the service does not answer, else with the config file.
func coordinatorCall(cmd, configPath, coordinatorUrl string, args []string) (*clientapi.PollResponse, error) {
	req := wgpclient.Request{Cmd: "poll"}
	if cmd == "exit-set" {
		req = wgpclient.Request{Cmd: cmd, Exit: args[0]}
	}
	if configPath == "" && coordinatorUrl == "" {
		resp, err := wgpclient.Call(req)
		if err == nil {
			return resp.Poll, nil
		}
		if !errors.Is(err, wgpclient.ErrNoService) {
			return nil, err
		}
	}
	if configPath == "" {
		configPath = wgpclient.DefaultConfigPath()
	}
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
	if req.Cmd == "poll" {
		return coordinator.Poll(ctx, version)
	}
	return wgpclient.ChooseExit(ctx, coordinator, version, req.Exit)
}

func or(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func printStatus(st *wgpclient.Status) error {
	kind := map[bool]string{true: "managed", false: "plain"}[st.Managed]
	fmt.Printf("config:     %s\n", or(st.Config, "none (wgp-client import <file>)"))
	if st.Config != "" {
		fmt.Printf("kind:       %s\nconnected:  %v\n", kind, st.Connected)
	}
	if st.Jumper != "" {
		fmt.Printf("jumper:     %s\n", st.Jumper)
		fmt.Printf("transport:  %s\n", st.Transport)
		if st.Strategy != "" && st.Strategy != st.Transport {
			fmt.Printf("            (%s is chosen, but the jumpers do not offer it)\n", st.Strategy)
		}
	}
	if st.SplitTunnel {
		fmt.Println("exit:       no usable exit, split tunnel")
	}
	if st.Error != "" {
		fmt.Printf("error:      %s\n", st.Error)
	}
	if len(st.Exits) == 0 {
		return nil
	}
	fmt.Println()
	return printExits(st.Exits, st.AssignedExit)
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
