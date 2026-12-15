//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/h44z/wg-portal/internal/wgpclient"
)

const serviceName = "wgp-client"

// runService runs as the Windows service "wgp-client" (logging to %ProgramData%\wgp-client\wgp-client.log) with
// the configs and the pipe (docs/design/wgp-client-gui.md), or runs one config in the foreground when started from
// a console, for debugging. legacy is the config of a service installed before the configs directory.
func runService(legacy string, run func(context.Context) error) error {
	isService, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !isService {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		return run(ctx)
	}
	dir := filepath.Dir(wgpclient.StatePath())
	if err := wgpclient.SecureDir(dir); err != nil {
		return err
	}
	logPath := filepath.Join(dir, "wgp-client.log")
	// shortcut: rotated only at service start (one .old), use a rotating writer if 10 MB per run is not enough
	if fi, err := os.Stat(logPath); err == nil && fi.Size() > 10<<20 {
		_ = os.Rename(logPath, logPath+".old")
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	log.SetOutput(f) // slog's default handler writes through the log package
	return svc.Run(serviceName, handler{func(ctx context.Context) error {
		s, err := wgpclient.NewService(dir, version, legacy)
		if err != nil {
			return err
		}
		l, err := winio.ListenPipe(pipePath, &winio.PipeConfig{SecurityDescriptor: pipeSddl})
		if err != nil {
			return fmt.Errorf("pipe %s: %w", pipePath, err)
		}
		defer l.Close()
		go acceptPipe(ctx, l, s)
		s.Serve(ctx)
		return nil
	}})
}

const pipePath = `\\.\pipe\wgp-client`

// pipeSddl: owned by SYSTEM, which a squatter cannot fake (dialPipe checks it). SYSTEM and the Administrators have
// full access, users logged on at the machine (interactive) read and write, without FILE_CREATE_PIPE_INSTANCE so
// they cannot serve the pipe themselves; others, e.g. a standard user logged on over SSH, have no access. go-winio
// rejects remote clients.
const pipeSddl = "O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)"

func acceptPipe(ctx context.Context, l net.Listener, s *wgpclient.Service) {
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() == nil {
				slog.Error("pipe closed", "error", err)
			}
			return
		}
		go func() {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(time.Minute))
			if err := s.Answer(ctx, conn); err != nil {
				slog.Debug("pipe request failed", "error", err)
			}
		}()
	}
}

// dialPipe connects to the service's pipe, refusing a pipe that SYSTEM does not own.
func dialPipe(ctx context.Context) (net.Conn, error) {
	conn, err := winio.DialPipeAccess(ctx, pipePath, windows.GENERIC_READ|windows.FILE_WRITE_DATA)
	if err != nil {
		return nil, err
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(conn.(interface{ Fd() uintptr }).Fd()),
		windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err == nil {
		var owner *windows.SID
		if owner, _, err = sd.Owner(); err == nil && !owner.IsWellKnown(windows.WinLocalSystemSid) {
			err = fmt.Errorf("owned by %s, not SYSTEM", owner)
		}
	}
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("pipe %s: %w", pipePath, err)
	}
	return conn, nil
}

type handler struct{ run func(context.Context) error }

func (h handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			slog.Error("wgp-client stopped", "error", err)
			return false, 1 // the recovery action restarts the service
		case r := <-req:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 60_000}
				cancel()
				<-done // removes wgp0
				return false, 0
			}
		}
	}
}

// installService installs and starts the service; with configPath it imports that config and connects it first.
func installService(configPath, coordinatorUrl string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir := filepath.Dir(wgpclient.StatePath())
	if err := wgpclient.SecureDir(dir); err != nil {
		return err
	}
	if configPath != "" {
		content, err := os.ReadFile(configPath)
		if err != nil {
			return err
		}
		s, err := wgpclient.NewService(dir, version, "")
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		name := wgpclient.ConfigName(configPath)
		if err := s.Import(ctx, name, string(content), coordinatorUrl); err != nil {
			return err
		}
		if err := s.Connect(name); err != nil {
			return err
		}
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		DisplayName:  "wg-portal managed client (wgp-client)",
		Description:  "WireGuard tunnel wgp0 with jumper failover, see the wg-portal high availability guide",
		StartType:    mgr.StartAutomatic,
		Dependencies: []string{"Nsi", "TcpIp"}, // as WireGuard's own tunnel services
	}, "run")
	if err != nil {
		return fmt.Errorf("create service %s: %w", serviceName, err)
	}
	defer s.Close()
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 10 * time.Second}}, 0); err != nil {
		return err
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return err
	}
	return s.Start()
}

func uninstallService() error {
	return withService(func(s *mgr.Service) error {
		stopAndWait(s)
		return s.Delete()
	})
}

// startService sets the service back to automatic start and starts it.
func startService() error {
	return withService(func(s *mgr.Service) error {
		if err := setStartType(s, mgr.StartAutomatic); err != nil {
			return err
		}
		if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return err
		}
		return nil
	})
}

// stopService stops the service (removing the tunnel) and sets it to manual start, so it stays down after a reboot.
func stopService() error {
	return withService(func(s *mgr.Service) error {
		if err := setStartType(s, mgr.StartManual); err != nil {
			return err
		}
		stopAndWait(s)
		return nil
	})
}

func withService(f func(s *mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("open service %s (is it installed?): %w", serviceName, err)
	}
	defer s.Close()
	return f(s)
}

func setStartType(s *mgr.Service, startType uint32) error {
	c, err := s.Config()
	if err != nil {
		return err
	}
	c.StartType = startType
	return s.UpdateConfig(c)
}

func stopAndWait(s *mgr.Service) {
	if st, err := s.Control(svc.Stop); err == nil { // an error: not running
		for deadline := time.Now().Add(time.Minute); st.State != svc.Stopped && time.Now().Before(deadline); {
			time.Sleep(time.Second / 2)
			if st, err = s.Query(); err != nil {
				break
			}
		}
	}
}
