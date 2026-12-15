//go:build windows

// wgp-client-setup installs, upgrades and removes wgp-client on Windows (docs/design/wgp-client-gui.md): the
// service, the tray app and, if missing, WireGuard for Windows. It embeds wgp-client.exe and wgp-tray.exe from
// payload/, where "make build-wgp-client-windows" puts them. Build with -ldflags -H=windowsgui.
package main

import (
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

//go:embed payload
var payload embed.FS

// version is set at build time: -ldflags "-X main.version=..."
var version = "dev"

const (
	title        = "wgp-client setup"
	runKey       = `Software\Microsoft\Windows\CurrentVersion\Run`
	uninstallKey = `Software\Microsoft\Windows\CurrentVersion\Uninstall\wgp-client`
	usage        = `wgp-client-setup.exe [/quiet] [/config <file> [/coordinator <url>]]
wgp-client-setup.exe [/quiet] /uninstall [/keep-configs]

  /quiet         no questions, no messages; errors go to %TEMP%\wgp-client-setup.log and exit code 1
  /config        import this WireGuard config and connect it
  /coordinator   make a plain config managed: the wg-portal URL (https://...)
  /uninstall     remove wgp-client (WireGuard for Windows stays)
  /keep-configs  keep the configs and settings in %ProgramData%\wgp-client`
)

var quiet bool

const idOK = 1 // MessageBox: OK pressed

func main() {
	if err := run(os.Args[1:]); err != nil {
		if quiet {
			if f, ferr := os.OpenFile(filepath.Join(os.TempDir(), "wgp-client-setup.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); ferr == nil {
				fmt.Fprintf(f, "%s %s: %v\n", time.Now().Format(time.RFC3339), strings.Join(os.Args, " "), err)
				f.Close()
			}
		} else {
			message(err.Error(), windows.MB_ICONERROR)
		}
		os.Exit(1)
	}
}

func run(args []string) error {
	var uninstall, keepConfigs bool
	var config, coordinator string
	for i := 0; i < len(args); i++ {
		switch a := strings.ToLower(args[i]); a {
		case "/quiet":
			quiet = true
		case "/uninstall":
			uninstall = true
		case "/keep-configs":
			keepConfigs = true
		case "/config", "/coordinator":
			if i++; i == len(args) {
				return fmt.Errorf("%s needs a value\n\n%s", a, usage)
			}
			if a == "/config" {
				config = args[i]
			} else {
				coordinator = args[i]
			}
		default:
			return fmt.Errorf("unknown option %s\n\n%s", args[i], usage)
		}
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return elevate(args)
	}
	dir := filepath.Join(os.Getenv("ProgramFiles"), "wgp-client")
	if uninstall {
		if !confirm("Remove wgp-client? The tunnel goes down." + map[bool]string{true: "", false: " Its configs are deleted."}[keepConfigs]) {
			return nil
		}
		if err := remove(dir, keepConfigs); err != nil {
			return err
		}
		message("wgp-client is removed. WireGuard for Windows stays.", windows.MB_ICONINFORMATION)
		return nil
	}
	if config != "" {
		var err error
		if config, err = filepath.Abs(config); err != nil {
			return err
		}
	}
	if !confirm("Install wgp-client " + version + "? WireGuard for Windows is installed too if it is missing.") {
		return nil
	}
	if err := install(dir, config, coordinator); err != nil {
		return err
	}
	message("wgp-client "+version+" is installed. Its icon is in the notification area: add a config there.",
		windows.MB_ICONINFORMATION)
	return nil
}

// install copies the files, (re)creates the service and registers the tray. Upgrades go the same way: the running
// files are renamed out of the way (Windows allows that), the old service is removed and created again; the
// configs and settings in %ProgramData%\wgp-client stay, so the service reconnects as before.
func install(dir, config, coordinator string) error {
	if err := ensureWireGuard(); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	files, err := fs.Glob(payload, "payload/*.exe")
	if err != nil {
		return err
	}
	if len(files) != 2 {
		return errors.New("this setup was built without wgp-client.exe and wgp-tray.exe (make build-wgp-client-windows)")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	for _, f := range append(files, "self") {
		name := filepath.Base(f)
		if f == "self" {
			name = "wgp-client-setup.exe" // for the uninstall entry
		}
		dst := filepath.Join(dir, name)
		if strings.EqualFold(dst, self) {
			continue
		}
		_ = os.Remove(dst + ".old")
		if err := os.Rename(dst, dst+".old"); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		var b []byte
		if f == "self" {
			b, err = os.ReadFile(self)
		} else {
			b, err = payload.ReadFile(f)
		}
		if err == nil {
			err = os.WriteFile(dst, b, 0o755)
		}
		if err != nil {
			return err
		}
	}
	exe := filepath.Join(dir, "wgp-client.exe")
	if err := removeService(exe); err != nil {
		return err
	}
	stopTrays()
	for _, f := range []string{"wgp-client.exe", "wgp-tray.exe", "wgp-client-setup.exe"} {
		_ = os.Remove(filepath.Join(dir, f+".old"))
	}
	// a service installed before this setup ran from here
	_ = os.Remove(filepath.Join(os.Getenv("ProgramData"), "wgp-client", "wgp-client.exe"))

	args := []string{"install"}
	if config != "" {
		args = append(args, "--config", config)
	}
	if coordinator != "" {
		args = append(args, "--coordinator", coordinator)
	}
	if err := wgpClient(exe, args...); err != nil {
		return err
	}

	tray := filepath.Join(dir, "wgp-tray.exe")
	if err := setValues(runKey, map[string]any{"wgp-tray": `"` + tray + `"`}); err != nil {
		return err
	}
	if err := setValues(uninstallKey, map[string]any{
		"DisplayName":     "wgp-client",
		"DisplayVersion":  version,
		"Publisher":       "wg-portal",
		"InstallLocation": dir,
		"DisplayIcon":     tray,
		"UninstallString": `"` + filepath.Join(dir, "wgp-client-setup.exe") + `" /uninstall`,
		"NoModify":        uint32(1),
		"NoRepair":        uint32(1),
	}); err != nil {
		return err
	}
	if err := shortcut(tray); err != nil {
		return err
	}
	startTray(tray)
	return nil
}

// remove takes everything away again; WireGuard for Windows stays (other tunnels may use it).
func remove(dir string, keepConfigs bool) error {
	if err := removeService(filepath.Join(dir, "wgp-client.exe")); err != nil {
		return err
	}
	stopTrays()
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, runKey, registry.SET_VALUE); err == nil {
		_ = k.DeleteValue("wgp-tray")
		k.Close()
	}
	if err := registry.DeleteKey(registry.LOCAL_MACHINE, uninstallKey); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	_ = os.Remove(shortcutPath())
	if !keepConfigs {
		if err := os.RemoveAll(filepath.Join(os.Getenv("ProgramData"), "wgp-client")); err != nil {
			return err
		}
	}
	self, _ := os.Executable()
	if !strings.EqualFold(filepath.Dir(self), dir) {
		return os.RemoveAll(dir)
	}
	// A running exe cannot delete itself: the rest goes now, and a cmd removes the folder once this setup has exited.
	// WMI starts that cmd, outside this setup's job: Task Scheduler (so a rollout tool may too) kills a task's job when
	// it ends. If WMI fails, the folder goes at the next reboot.
	for _, f := range []string{"wgp-client.exe", "wgp-tray.exe"} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	script := fmt.Sprintf(`$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = 'cmd.exe /c ping -n 3 127.0.0.1 >nul & rd /s /q "%s"'}; exit $r.ReturnValue`, dir)
	if powershell(script) != nil {
		for _, f := range []string{self, dir} {
			p, _ := windows.UTF16PtrFromString(f)
			_ = windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
		}
	}
	return nil
}

// removeService stops and deletes the service (it removes wgp0); a missing service is fine.
func removeService(exe string) error {
	err := wgpClient(exe, "uninstall")
	if err != nil && strings.Contains(err.Error(), "is it installed?") {
		return nil
	}
	if err != nil && errors.Is(err, fs.ErrNotExist) { // no exe: nothing was installed here
		return nil
	}
	return err
}

func wgpClient(exe string, args ...string) error {
	if _, err := os.Stat(exe); err != nil {
		return err
	}
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("wgp-client %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// stopTrays ends the tray in every session: it holds wgp-tray.exe.
func stopTrays() {
	cmd := exec.Command("taskkill.exe", "/f", "/im", "wgp-tray.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	_ = cmd.Run() // fails when none runs
}

// startTray starts the tray for the user who runs the setup, without elevation: explorer starts it. Run as
// SYSTEM (a software rollout) there is no user to start it for; it starts at the next login.
func startTray(tray string) {
	if u, err := windows.GetCurrentProcessToken().GetTokenUser(); err != nil || u.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return
	}
	_ = exec.Command(filepath.Join(os.Getenv("SystemRoot"), "explorer.exe"), tray).Start()
}

func setValues(path string, values map[string]any) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	for name, v := range values {
		switch v := v.(type) {
		case string:
			err = k.SetStringValue(name, v)
		case uint32:
			err = k.SetDWordValue(name, v)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func shortcutPath() string {
	return filepath.Join(os.Getenv("ProgramData"), `Microsoft\Windows\Start Menu\Programs\wgp-client.lnk`)
}

// shortcut puts the tray into the Start menu, to start it again after "Quit tray".
// shortcut: PowerShell's WScript.Shell writes the .lnk, IShellLink over COM if PowerShell is ever missing.
func shortcut(target string) error {
	script := fmt.Sprintf(`$s = (New-Object -ComObject WScript.Shell).CreateShortcut('%s'); $s.TargetPath = '%s'; $s.Save()`,
		shortcutPath(), target)
	if err := powershell(script); err != nil {
		return fmt.Errorf("start menu shortcut: %w", err)
	}
	return nil
}

// powershell runs script, passed encoded so that no quoting gets in the way.
func powershell(script string) error {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// elevate starts the setup again as administrator (a UAC prompt): it writes to Program Files and HKLM and manages
// the service. Without a manifest, so its tests run unelevated.
func elevate(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cwd, err := os.Getwd() // for a relative /config
	if err != nil {
		return err
	}
	for i, a := range args {
		args[i] = syscall.EscapeArg(a)
	}
	err = windows.ShellExecute(0, windows.StringToUTF16Ptr("runas"), windows.StringToUTF16Ptr(exe),
		windows.StringToUTF16Ptr(strings.Join(args, " ")), windows.StringToUTF16Ptr(cwd), windows.SW_NORMAL)
	if errors.Is(err, windows.ERROR_CANCELLED) {
		return errors.New("the setup needs administrator rights")
	}
	return err
}

func confirm(text string) bool {
	if quiet {
		return true
	}
	return message(text, windows.MB_OKCANCEL|windows.MB_ICONQUESTION) == idOK
}

func message(text string, style uint32) int32 {
	if quiet {
		return idOK
	}
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString(title)
	r, _ := windows.MessageBox(0, t, c, style)
	return r
}
