//go:build windows

// wgp-tray is the tray icon of the wgp-client service on Windows (docs/design/wgp-client-gui.md). It runs as the
// logged-in user and talks to the service over its pipe. walk needs wgp-tray.manifest next to the exe, as
// wgp-tray.exe.manifest, before the first start; build with -ldflags -H=windowsgui.
package main

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tailscale/walk"
	"golang.org/x/sys/windows"

	"github.com/h44z/wg-portal/internal/clientapi"
	"github.com/h44z/wg-portal/internal/wgpclient"
)

const title = "wgp-client"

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
	ni                                *walk.NotifyIcon
	icons                             [3]*walk.Icon // by look
	cur                               state
	seen                              bool // cur holds a fetched state
	refresh                           chan struct{}
	configsMenu, removeMenu, exitMenu *walk.Menu
	configsAct, removeAct, exitAct    *walk.Action
	win                               *walk.Dialog
	text                              *walk.TextLabel
	shown                             string
	shownOnce                         bool
}

func run() error {
	app, err := walk.InitApp()
	if err != nil {
		return err
	}
	t := &tray{refresh: make(chan struct{}, 1)}
	for i, c := range []color.RGBA{{150, 150, 150, 255}, {230, 160, 0, 255}, {40, 170, 70, 255}} {
		if t.icons[i], err = walk.NewIconFromImageForDPI(dot(c), 96); err != nil {
			return err
		}
	}
	for _, m := range []struct {
		menu **walk.Menu
		act  **walk.Action
		text string
	}{{&t.configsMenu, &t.configsAct, "Configs"}, {&t.removeMenu, &t.removeAct, "Remove config"}, {&t.exitMenu, &t.exitAct, "Exit"}} {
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
	t.ni.MouseUp().Attach(func(_, _ int, b walk.MouseButton) {
		if b == walk.LeftButton {
			t.showWindow()
		}
	})
	_ = t.ni.SetIcon(t.icons[lookOff])
	_ = t.ni.SetToolTip(title)
	if err := t.ni.SetVisible(true); err != nil {
		return err
	}
	go t.poll()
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
	if t.win != nil && t.win.Visible() {
		t.showReport()
	}
}

func (t *tray) buildMenu() {
	s := t.cur
	top := t.ni.ContextMenu().Actions()
	_ = top.Clear()
	for _, l := range s.lines() {
		_ = t.add(top, l, nil).SetEnabled(false)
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

		cm, rm := t.configsMenu.Actions(), t.removeMenu.Actions()
		_, _ = cm.Clear(), rm.Clear()
		for _, c := range s.configs {
			a := t.add(cm, c.Name+"\t"+c.Endpoint, t.do(wgpclient.Request{Cmd: "connect", Name: c.Name}, ""))
			_ = a.SetCheckable(true)
			_ = a.SetChecked(c.Active)
			t.add(rm, c.Name, t.remove(c.Name))
		}
		_ = cm.Add(walk.NewSeparatorAction())
		t.add(cm, "Add config...", t.addConfig)
		if len(s.configs) > 0 {
			_ = cm.Add(t.removeAct)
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
	}
	_ = top.Add(walk.NewSeparatorAction())
	t.add(top, "Status window", t.showWindow)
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

// showWindow shows the status window: a dialog (a MainWindow brings an empty menu and tool bar that cover the top)
// with a label (an edit control selects all its text when it gets the focus).
func (t *tray) showWindow() {
	if t.win == nil {
		var err error
		if t.win, err = walk.NewDialog(nil); err == nil {
			_ = t.win.SetTitle(title)
			_ = t.win.SetLayout(walk.NewVBoxLayout())
			if t.text, err = walk.NewTextLabel(t.win); err == nil {
				_, err = walk.NewVSpacer(t.win)
			}
		}
		if err != nil {
			walk.MsgBox(nil, title, err.Error(), walk.MsgBoxIconError)
			return
		}
		if font, err := walk.NewFont("Consolas", 10, 0); err == nil {
			t.text.SetFont(font)
		}
		t.win.Closing().Attach(func(canceled *bool, _ walk.CloseReason) { // keep it for the next time
			*canceled = true
			t.win.Hide()
		})
	}
	t.showReport()
	first := !t.shownOnce
	t.win.Show()
	if first { // the first Show sizes the dialog to its content: tall and narrow
		_ = t.win.SetSize(walk.Size{Width: 640, Height: 360})
		t.shownOnce = true
	}
	_ = t.win.Activate()
}

func (t *tray) showReport() {
	if r := report(t.cur); r != t.shown {
		_ = t.text.SetText(r)
		t.shown = r
	}
}
