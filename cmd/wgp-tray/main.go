//go:build windows

// wgp-tray is the tray icon of the wgp-client service on Windows (docs/design/wgp-client-gui.md). It runs as the
// logged-in user and talks to the service over its pipe. Build with -ldflags -H=windowsgui (no console window).
package main

// walk needs common controls 6: the manifest is embedded as a resource (the .syso, committed).
//go:generate go run github.com/akavel/rsrc@v0.10.2 -manifest wgp-tray.manifest -o rsrc_windows_amd64.syso

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/tailscale/walk"
	"golang.org/x/sys/windows"

	"github.com/h44z/wg-portal/pkg/clientapi"
	"github.com/h44z/wg-portal/pkg/wgpclient"
)

const title = "wgp-client"

// Set by the release build (-ldflags -X): the version, and where and with which key it checks for updates; a build
// without updateURL or updateKey does not check.
var version, updateURL, updateKey = "dev", "", ""

func main() {
	// one tray per session: the Run key and the Start menu shortcut may both start it
	if _, err := windows.CreateMutex(nil, false, windows.StringToUTF16Ptr(`Local\wgp-tray`)); errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return
	}
	if err := run(); err != nil {
		walk.MsgBox(nil, title, err.Error(), walk.MsgBoxIconError)
		os.Exit(1)
	}
}

type tray struct {
	ni                                                      *walk.NotifyIcon
	icons                                                   [3]*walk.Icon // by look
	cur                                                     state
	seen                                                    bool // cur holds a fetched state
	refresh                                                 chan struct{}
	statusMenu, configsMenu, editMenu, removeMenu, exitMenu, transportMenu *walk.Menu
	statusAct, configsAct, editAct, removeAct, exitAct, transportAct      *walk.Action
	lineActs, detailActs                                    []*walk.Action // the status lines of the menu last built

	mu    sync.Mutex
	edits map[string]time.Time // config name -> modification time of its file in editDir when last imported
	newer *wgpclient.Release   // a newer release, nil = none (UI thread only)
}

func run() error {
	app, err := walk.InitApp()
	if err != nil {
		return err
	}
	t := &tray{refresh: make(chan struct{}, 1), edits: map[string]time.Time{}}
	_ = os.RemoveAll(editDir()) // copies left by a tray that did not quit cleanly hold private keys
	defer os.RemoveAll(editDir())
	for i, c := range []color.RGBA{{150, 150, 150, 255}, {230, 160, 0, 255}, {40, 170, 70, 255}} {
		if t.icons[i], err = walk.NewIconFromImageForDPI(dot(c), 96); err != nil {
			return err
		}
	}
	for _, m := range []struct {
		menu **walk.Menu
		act  **walk.Action
		text string
	}{{&t.statusMenu, &t.statusAct, "Status"}, {&t.configsMenu, &t.configsAct, "Configs"}, {&t.editMenu, &t.editAct, "Edit config"}, {&t.removeMenu, &t.removeAct, "Remove config"}, {&t.exitMenu, &t.exitAct, "Exit"}, {&t.transportMenu, &t.transportAct, "Connect over"}} {
		if *m.menu, err = walk.NewMenu(); err != nil {
			return err
		}
		*m.act = walk.NewMenuAction(*m.menu)
		_ = (*m.act).SetText(m.text)
	}
	if t.ni, err = walk.NewNotifyIcon(); err != nil {
		return err
	}
	defer t.ni.Dispose()
	t.ni.ShowingContextMenu().Attach(func() bool { t.buildMenu(); return true })
	t.ni.MouseUp().Attach(func(x, y int, b walk.MouseButton) {
		if b == walk.LeftButton {
			t.ni.ShowContextMenu(x, y)
		}
	})
	_ = t.ni.SetIcon(t.icons[lookOff])
	_ = t.ni.SetToolTip(title)
	if err := t.ni.SetVisible(true); err != nil {
		return err
	}
	go t.poll()
	go t.checkUpdates()
	app.Run()
	return nil
}

// dot is the tray icon: a filled circle in the state's color.
func dot(c color.RGBA) image.Image {
	img := image.NewRGBA(image.Rect(0, 0, 32, 32))
	for y := range 32 {
		for x := range 32 {
			if dx, dy := x*2-31, y*2-31; dx*dx+dy*dy <= 27*27 {
				img.Set(x, y, c)
			}
		}
	}
	return img
}

// poll asks the service every 2 s, or at once after an action.
// shortcut: up to 2 s until a change shows; push events from the service if that becomes annoying.
func (t *tray) poll() {
	for {
		t.saveEdits()
		s := state{}
		resp, err := wgpclient.Call(wgpclient.Request{Cmd: "status"})
		if err != nil {
			s.err = err
		} else {
			s.st = resp.Status
			if resp, err := wgpclient.Call(wgpclient.Request{Cmd: "list"}); err == nil {
				s.configs = resp.Configs
			}
		}
		walk.App().Synchronize(func() { t.update(s) })
		select {
		case <-t.refresh:
		case <-time.After(2 * time.Second):
		}
	}
}

func (t *tray) update(s state) {
	if t.seen {
		if n := notices(t.cur, s); len(n) > 0 {
			_ = t.ni.ShowInfo(title, strings.Join(n, "\n"))
		}
	}
	t.cur, t.seen = s, true
	_ = t.ni.SetIcon(t.icons[s.look()])
	tip := title + "\n" + strings.Join(s.lines(), "\n")
	if len(tip) > 127 { // the shell's limit
		tip = tip[:127]
	}
	_ = t.ni.SetToolTip(tip)
	t.refreshMenu(s)
}

// refreshMenu rewrites the status lines of the menu, which may be open, and repaints an open one: Windows does not
// repaint a changed item of an open menu by itself.
// shortcut: a line that appears or goes while the menu is open shows at its next opening.
func (t *tray) refreshMenu(s state) {
	for _, m := range []struct {
		acts []*walk.Action
		text []string
	}{{t.lineActs, s.lines()}, {t.detailActs, s.details()}} {
		if len(m.acts) == len(m.text) {
			for i, a := range m.acts {
				_ = a.SetText(m.text[i])
			}
		}
	}
	_ = windows.EnumWindows(repaintMenu, nil)
}

var invalidateRect = windows.NewLazySystemDLL("user32.dll").NewProc("InvalidateRect")

// repaintMenu is an EnumWindows callback (created once: callbacks are never freed) that repaints this process's
// popup menus, the window class "#32768".
var repaintMenu = windows.NewCallback(func(h windows.HWND, _ uintptr) uintptr {
	var pid uint32
	var class [16]uint16
	if _, err := windows.GetWindowThreadProcessId(h, &pid); err == nil && pid == uint32(os.Getpid()) {
		if n, _ := windows.GetClassName(h, &class[0], int32(len(class))); windows.UTF16ToString(class[:n]) == "#32768" {
			_, _, _ = invalidateRect.Call(uintptr(h), 0, 1)
		}
	}
	return 1 // go on
})

func (t *tray) buildMenu() {
	s := t.cur
	top := t.ni.ContextMenu().Actions()
	_ = top.Clear()
	t.lineActs, t.detailActs = nil, nil
	for _, l := range s.lines() {
		a := t.add(top, l, nil)
		_ = a.SetEnabled(false)
		t.lineActs = append(t.lineActs, a)
	}
	if d := s.details(); len(d) > 0 {
		sm := t.statusMenu.Actions()
		_ = sm.Clear()
		for _, l := range d {
			a := t.add(sm, l, nil)
			_ = a.SetEnabled(false)
			t.detailActs = append(t.detailActs, a)
		}
		_ = top.Add(t.statusAct)
	}
	_ = top.Add(walk.NewSeparatorAction())
	if s.st == nil {
		t.add(top, "Start service", t.startService)
	} else {
		if s.st.Connected {
			t.add(top, "Disconnect", t.do(wgpclient.Request{Cmd: "disconnect"}, ""))
		} else if s.st.Config != "" {
			t.add(top, "Connect", t.do(wgpclient.Request{Cmd: "connect"}, ""))
		}

		cm, edm, rm := t.configsMenu.Actions(), t.editMenu.Actions(), t.removeMenu.Actions()
		_, _, _ = cm.Clear(), edm.Clear(), rm.Clear()
		for _, c := range s.configs {
			a := t.add(cm, c.Name+"\t"+c.Endpoint, t.do(wgpclient.Request{Cmd: "connect", Name: c.Name}, ""))
			_ = a.SetCheckable(true)
			_ = a.SetChecked(c.Active)
			t.add(edm, c.Name, t.edit(c.Name))
			t.add(rm, c.Name, t.remove(c.Name))
		}
		_ = cm.Add(walk.NewSeparatorAction())
		t.add(cm, "Add config...", t.addConfig)
		if len(s.configs) > 0 {
			_, _ = cm.Add(t.editAct), cm.Add(t.removeAct)
		}
		_ = top.Add(t.configsAct)

		if s.st.Managed && len(s.st.Exits) > 0 {
			em := t.exitMenu.Actions()
			_ = em.Clear()
			t.exitItem(em, "Default", "default", s.st.AssignedExit == "")
			for _, e := range s.st.Exits {
				health := map[bool]string{true: "healthy", false: "not answering"}[e.Healthy]
				t.exitItem(em, e.Name+"\t"+or(e.EgressIp, e.TunnelIp)+", "+health, e.PeerId, e.PeerId == s.st.AssignedExit)
			}
			t.exitItem(em, "None (split tunnel)", "none", s.st.AssignedExit == clientapi.ExitNone)
			_ = top.Add(t.exitAct)
		}
		if s.st.Managed {
			tm := t.transportMenu.Actions()
			_ = tm.Clear()
			t.transportItem(tm, "WireGuard", clientapi.TransportPlain, s.st.Strategy != clientapi.TransportAwg)
			t.transportItem(tm, "AmneziaWG (if WireGuard is blocked)", clientapi.TransportAwg,
				s.st.Strategy == clientapi.TransportAwg)
			_ = top.Add(t.transportAct)
		}
		t.add(top, "Show log", t.showLog)
	}
	_ = top.Add(walk.NewSeparatorAction())
	_ = t.add(top, "Version "+version, nil).SetEnabled(false)
	if t.newer != nil {
		t.add(top, "Update to "+t.newer.Version, t.install(t.newer))
	}
	t.add(top, "Quit tray (the tunnel keeps running)", func() { walk.App().Exit(0) })
}

func (t *tray) add(l *walk.ActionList, text string, f func()) *walk.Action {
	a := walk.NewAction()
	_ = a.SetText(text)
	if f != nil {
		a.Triggered().Attach(f)
	}
	_ = l.Add(a)
	return a
}

func (t *tray) exitItem(l *walk.ActionList, text, exit string, checked bool) {
	a := t.add(l, text, t.do(wgpclient.Request{Cmd: "exit-set", Exit: exit}, ""))
	_ = a.SetCheckable(true)
	_ = a.SetChecked(checked)
}

func (t *tray) transportItem(l *walk.ActionList, text, kind string, checked bool) {
	a := t.add(l, text, t.do(wgpclient.Request{Cmd: "transport-set", Transport: kind}, ""))
	_ = a.SetCheckable(true)
	_ = a.SetChecked(checked)
}

// do returns an action that sends req in the background, then shows the error or done, and refreshes.
func (t *tray) do(req wgpclient.Request, done string) func() {
	return func() {
		go func() {
			_, err := wgpclient.Call(req)
			walk.App().Synchronize(func() {
				if err != nil {
					_ = t.ni.ShowError(title, err.Error())
				} else if done != "" {
					_ = t.ni.ShowInfo(title, done)
				}
			})
			select {
			case t.refresh <- struct{}{}:
			default:
			}
		}()
	}
}

func (t *tray) remove(name string) func() {
	return func() {
		if walk.MsgBox(nil, title, "Remove the config "+name+"? Its file, with its private key, is deleted.",
			walk.MsgBoxYesNo|walk.MsgBoxIconWarning) == walk.DlgCmdYes {
			t.do(wgpclient.Request{Cmd: "remove", Name: name}, "Removed "+name)()
		}
	}
}

// checkUpdates looks for a newer release at the start, then daily, and announces each one once. A failed check
// (no network yet right after logon) is retried every minute, silently.
func (t *tray) checkUpdates() {
	if updateURL == "" || updateKey == "" {
		return
	}
	for {
		wait := 24 * time.Hour
		r, err := wgpclient.LatestRelease(context.Background(), updateURL)
		if err != nil {
			wait = time.Minute
		} else if r.Newer(version) {
			walk.App().Synchronize(func() {
				if t.newer == nil || t.newer.Version != r.Version {
					_ = t.ni.ShowInfo(title, "wgp-client "+r.Version+" is available: Update in the menu")
				}
				t.newer = r
			})
		}
		time.Sleep(wait)
	}
}

// install downloads r's setup in a window with a progress bar, checks its signature and runs it (an administrator
// prompt); the setup asks before it installs, and restarts the tray. Closing the window cancels the download.
func (t *tray) install(r *wgpclient.Release) func() {
	return func() {
		dlg, bar, err := progressWindow("Downloading wgp-client " + r.Version + "...")
		if err != nil {
			_ = t.ni.ShowError(title, "Update failed: "+err.Error())
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		dlg.Closing().Attach(func(*bool, walk.CloseReason) { cancel() })
		dlg.Show()
		go func() {
			defer cancel()
			dir, err := os.MkdirTemp("", "wgp-client-update-")
			var path string
			if err == nil {
				percent := -1
				path, err = wgpclient.DownloadRelease(ctx, updateURL, r, updateKey, dir, func(done, total int64) {
					if p := int(done * 100 / max(total, 1)); total > 0 && p != percent { // one UI update per percent
						percent = p
						walk.App().Synchronize(func() { bar.SetValue(p) })
					}
				})
			}
			canceled := ctx.Err() != nil
			walk.App().Synchronize(func() { dlg.Close(walk.DlgCmdNone) })
			if canceled {
				return
			}
			if err == nil {
				err = windows.ShellExecute(0, windows.StringToUTF16Ptr("runas"), windows.StringToUTF16Ptr(path),
					nil, windows.StringToUTF16Ptr(dir), windows.SW_SHOWNORMAL)
			}
			if err != nil && !errors.Is(err, windows.ERROR_CANCELLED) { // ERROR_CANCELLED: the UAC prompt was declined
				walk.App().Synchronize(func() { _ = t.ni.ShowError(title, "Update failed: "+err.Error()) })
			}
		}()
	}
}

// progressWindow is a small window with text, a progress bar (0-100) and a Cancel button that closes it.
func progressWindow(text string) (*walk.Dialog, *walk.ProgressBar, error) {
	dlg, err := walk.NewDialogWithFixedSize(nil)
	if err != nil {
		return nil, nil, err
	}
	_ = dlg.SetTitle(title)
	_ = dlg.SetLayout(walk.NewVBoxLayout())
	label, _ := walk.NewLabel(dlg)
	_ = label.SetText(text)
	bar, err := walk.NewProgressBar(dlg)
	if err != nil {
		dlg.Dispose()
		return nil, nil, err
	}
	bar.SetRange(0, 100)
	_ = bar.SetMinMaxSize(walk.Size{Width: 320}, walk.Size{})
	cancel, _ := walk.NewPushButton(dlg)
	_ = cancel.SetText("Cancel")
	cancel.Clicked().Attach(dlg.Cancel)
	_ = dlg.SetCancelButton(cancel)
	return dlg, bar, nil
}

// editDir holds the configs being edited: in the user's profile, which other standard users cannot read.
func editDir() string { return filepath.Join(os.Getenv("LOCALAPPDATA"), "wgp-tray", "edit") }

// edit copies config name out of the service and opens the copy in the default editor for .conf files (Notepad if
// there is none); poll imports the copy again whenever it is saved.
func (t *tray) edit(name string) func() {
	return func() {
		go func() {
			path := filepath.Join(editDir(), name+".conf")
			resp, err := wgpclient.Call(wgpclient.Request{Cmd: "export", Name: name})
			if err == nil {
				err = os.MkdirAll(editDir(), 0o700)
			}
			if err == nil {
				err = os.WriteFile(path, []byte(resp.Content), 0o600)
			}
			var fi os.FileInfo
			if err == nil {
				fi, err = os.Stat(path)
			}
			if err != nil {
				walk.App().Synchronize(func() { _ = t.ni.ShowError(title, err.Error()) })
				return
			}
			t.mu.Lock()
			t.edits[name] = fi.ModTime()
			t.mu.Unlock()
			open(path)
		}()
	}
}

// open opens path in its default editor, Notepad if there is none.
func open(path string) {
	p := windows.StringToUTF16Ptr(path)
	if windows.ShellExecute(0, windows.StringToUTF16Ptr("open"), p, nil, nil, windows.SW_SHOWNORMAL) != nil {
		_ = windows.ShellExecute(0, windows.StringToUTF16Ptr("open"), windows.StringToUTF16Ptr("notepad.exe"),
			windows.StringToUTF16Ptr(`"`+path+`"`), nil, windows.SW_SHOWNORMAL)
	}
}

// showLog opens a console that follows the service's log: "wgp-client log -f", next to the tray. Only SYSTEM and
// the Administrators can read the file itself; the service hands it out over the pipe.
func (t *tray) showLog() {
	exe, err := os.Executable()
	if err == nil {
		err = windows.ShellExecute(0, windows.StringToUTF16Ptr("open"),
			windows.StringToUTF16Ptr(filepath.Join(filepath.Dir(exe), "wgp-client.exe")),
			windows.StringToUTF16Ptr("log -f"), nil, windows.SW_SHOWNORMAL)
	}
	if err != nil {
		_ = t.ni.ShowError(title, "Log: "+err.Error())
	}
}

// saveEdits imports every edited copy saved since its last import; the service checks it and reconnects if it is
// the running config.
func (t *tray) saveEdits() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for name, seen := range t.edits {
		path := filepath.Join(editDir(), name+".conf")
		fi, err := os.Stat(path)
		if err != nil || fi.ModTime().Equal(seen) {
			continue
		}
		t.edits[name] = fi.ModTime()
		content, err := os.ReadFile(path)
		if err == nil {
			_, err = wgpclient.Call(wgpclient.Request{Cmd: "import", Name: name, Content: string(content)})
		}
		walk.App().Synchronize(func() {
			if err != nil {
				_ = t.ni.ShowError(title, name+" not saved: "+err.Error())
			} else {
				_ = t.ni.ShowInfo(title, "Saved "+name)
			}
		})
	}
}

func (t *tray) addConfig() {
	dlg := walk.FileDialog{Title: "Add a WireGuard config", Filter: "WireGuard configs (*.conf)|*.conf"}
	if ok, err := dlg.ShowOpen(nil); err != nil || !ok {
		return
	}
	content, err := os.ReadFile(dlg.FilePath)
	var cfg *wgpclient.Config
	if err == nil {
		cfg, err = wgpclient.ParseConfig(bytes.NewReader(content))
	}
	if err != nil {
		walk.MsgBox(nil, title, err.Error(), walk.MsgBoxIconError)
		return
	}
	var coordinator string
	if !cfg.Managed() {
		var ok bool
		if coordinator, ok = askPortalUrl(); !ok {
			return
		}
	}
	name := wgpclient.ConfigName(dlg.FilePath)
	t.do(wgpclient.Request{Cmd: "import", Name: name, Content: string(content), Coordinator: coordinator}, "Added "+name)()
}

// askPortalUrl asks for the portal that manages a plain config; "" keeps it a plain tunnel.
func askPortalUrl() (string, bool) {
	dlg, err := walk.NewDialog(nil)
	if err != nil {
		return "", false
	}
	defer dlg.Dispose()
	_ = dlg.SetTitle(title)
	_ = dlg.SetLayout(walk.NewVBoxLayout())
	label, _ := walk.NewLabel(dlg)
	_ = label.SetText("This config is a plain tunnel: one server, no failover, no exits.\n" +
		"For a managed tunnel enter your wg-portal URL (https://...); leave it empty to keep it plain.")
	edit, _ := walk.NewLineEdit(dlg)
	ok, _ := walk.NewPushButton(dlg)
	_ = ok.SetText("OK")
	ok.Clicked().Attach(dlg.Accept)
	cancel, _ := walk.NewPushButton(dlg)
	_ = cancel.SetText("Cancel")
	cancel.Clicked().Attach(dlg.Cancel)
	_ = dlg.SetDefaultButton(ok)
	_ = dlg.SetCancelButton(cancel)
	if dlg.Run() != walk.DlgCmdOK {
		return "", false
	}
	return strings.TrimSpace(edit.Text()), true
}

// startService runs "wgp-client start" elevated (a UAC prompt); the service sits next to the tray.
func (t *tray) startService() {
	exe, err := os.Executable()
	if err == nil {
		err = windows.ShellExecute(0, windows.StringToUTF16Ptr("runas"),
			windows.StringToUTF16Ptr(filepath.Join(filepath.Dir(exe), "wgp-client.exe")),
			windows.StringToUTF16Ptr("start"), nil, windows.SW_HIDE)
	}
	if err != nil && !errors.Is(err, windows.ERROR_CANCELLED) {
		_ = t.ni.ShowError(title, "start the service: "+err.Error())
	}
}
