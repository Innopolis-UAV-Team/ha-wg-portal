package wgpclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

// Service is the Windows service behind the tray app (docs/design/wgp-client-gui.md). It keeps the configs in
// <dir>\configs, the active one and whether it is connected in <dir>\settings.json, runs the active config while
// connected and answers the pipe requests. Private keys leave it only for an administrator account (export).
type Service struct {
	dir, version string
	pollNow      chan struct{}
	live         atomic.Pointer[Live] // what the running config reports; Run writes it without s.mu
	strategy     atomic.Value         // settings.Strategy, read by Run without s.mu

	mu       sync.Mutex
	ctx      context.Context // set by Serve: nil while the service does not run (install)
	settings settings
	run      *running // the running config, nil while disconnected or after it failed
	runErr   string   // why the active config stopped
}

type settings struct {
	Active    string // the active config's name, "" = none
	Connected bool   // the user wants the tunnel up; kept over a reboot
	Strategy  string `json:",omitempty"` // the transport of every config (clientapi.Transport*), "" = plain
}

type running struct {
	name   string
	cancel context.CancelFunc
	done   chan error
}

// Request is one pipe request. Cmd: status, list, import (Name, Content, Coordinator), remove (Name),
// connect (Name, "" = the active config), disconnect, poll, exit-set (Exit: a name, peer id, none or default),
// transport-set (Transport: plain or awg, for every config),
// export (Name: the config file, keys included; administrator accounts only), log (Offset: what the log has after
// the Offset of the previous answer; 0 = its end).
type Request struct {
	Cmd, Name, Content, Coordinator, Exit string
	Transport                             string `json:",omitempty"`
	Offset                                int64  `json:",omitempty"`
}

type Response struct {
	Error   string                  `json:",omitempty"`
	Content string                  `json:",omitempty"` // export, log
	Offset  int64                   `json:",omitempty"` // log: the size of the log, the next request's Offset
	Status  *Status                 `json:",omitempty"`
	Configs []ConfigInfo            `json:",omitempty"`
	Poll    *clientapi.PollResponse `json:",omitempty"`
}

type Status struct {
	Config    string // the active config, "" = none
	Managed   bool
	Connected bool
	Error     string // why the active config does not run
	Strategy  string `json:",omitempty"` // the transport the user chose, "" = plain; Live.Transport is the one in use
	Live
	Rx, Tx    int64     // bytes received from and sent to the jumper, while running
	Handshake time.Time // the last handshake with the jumper, zero = none yet
}

// LogName is the service's log file in its directory; logTail is how much of its end the log request returns.
const (
	LogName = "wgp-client.log"
	logTail = 256 << 10
)

// ConfigInfo describes a config without its keys.
type ConfigInfo struct {
	Name, Endpoint, Coordinator string
	Active                      bool
}

var configName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ConfigName is the name a config file is imported under: its file name without .conf.
func ConfigName(path string) string { return strings.TrimSuffix(filepath.Base(path), ".conf") }

// NewService loads the settings from dir. On the first start (no settings yet) it imports legacy, the config of a
// service installed with "install --config", if that file exists, and connects it.
func NewService(dir, version, legacy string) (*Service, error) {
	s := &Service{dir: dir, version: version, pollNow: make(chan struct{}, 1)}
	s.strategy.Store("")
	raw, err := os.ReadFile(s.settingsPath())
	if err == nil {
		err = json.Unmarshal(raw, &s.settings)
		s.strategy.Store(s.settings.Strategy)
		return s, err
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if content, err := os.ReadFile(legacy); legacy != "" && err == nil {
		name := ConfigName(legacy)
		if err := s.Import(context.Background(), name, string(content), ""); err != nil {
			return nil, fmt.Errorf("import %s: %w", legacy, err)
		}
		return s, s.Connect(name)
	}
	return s, nil
}

// Serve runs the connected config until ctx ends, then removes the tunnel.
func (s *Service) Serve(ctx context.Context) {
	s.mu.Lock()
	s.ctx = ctx
	s.startLocked()
	s.mu.Unlock()
	<-ctx.Done()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked()
}

func (s *Service) settingsPath() string { return filepath.Join(s.dir, "settings.json") }
func (s *Service) configPath(name string) string {
	return filepath.Join(s.dir, "configs", name+".conf")
}
func (s *Service) statePath(name string) string { return filepath.Join(s.dir, "state-"+name+".json") }

func (s *Service) saveLocked() error {
	raw, err := json.Marshal(s.settings)
	if err != nil {
		return err
	}
	return os.WriteFile(s.settingsPath(), raw, 0o600)
}

func validName(name string) error {
	if !configName.MatchString(name) {
		return fmt.Errorf("invalid config name %q: letters, digits, '.', '_' and '-' only", name)
	}
	return nil
}

// existing returns the path of config name, if there is one.
func (s *Service) existing(name string) (string, error) {
	if err := validName(name); err != nil {
		return "", err
	}
	path := s.configPath(name)
	if _, err := os.Stat(path); err != nil {
		return "", fmt.Errorf("no config %q", name)
	}
	return path, nil
}

func (s *Service) config(name string) (*Config, error) {
	path, err := s.existing(name)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseConfig(f)
}

// startLocked runs the active config if it is connected and the service runs, in place of the running one.
func (s *Service) startLocked() {
	if s.ctx == nil || !s.settings.Connected || s.settings.Active == "" {
		s.stopLocked()
		return
	}
	name := s.settings.Active
	if s.run != nil && s.run.name == name {
		return
	}
	s.stopLocked()
	cfg, err := s.config(name)
	if err != nil {
		s.runErr = err.Error()
		slog.Error("cannot start the config", "config", name, "error", err)
		return
	}
	ctx, cancel := context.WithCancel(s.ctx)
	r := &running{name: name, cancel: cancel, done: make(chan error, 1)}
	go func() {
		err := Run(ctx, cfg, s.version, Hooks{StatePath: s.statePath(name), PollNow: s.pollNow,
			Strategy: func() string { return s.strategy.Load().(string) }, Report: func(l Live) { s.live.Store(&l) }})
		if err != nil {
			slog.Error("the config stopped", "config", name, "error", err)
		}
		r.done <- err
	}()
	s.run = r
	slog.Info("connected", "config", name)
}

// stopLocked stops the running config and waits until the tunnel is removed.
func (s *Service) stopLocked() {
	if s.run != nil {
		s.run.cancel()
		<-s.run.done
		s.run = nil
		slog.Info("disconnected")
	}
	s.runErr = ""
	s.live.Store(nil)
}

// Import stores content as config name, replacing a config of that name; with coordinator it makes a plain config
// managed first (Manage). The first config becomes the active one.
func (s *Service) Import(ctx context.Context, name, content, coordinator string) error {
	if err := validName(name); err != nil {
		return err
	}
	if _, err := ParseConfig(strings.NewReader(content)); err != nil {
		return err
	}
	s.mu.Lock() // shortcut: held during Manage's key fetch (15 s at most), status waits meanwhile
	defer s.mu.Unlock()
	path := s.configPath(name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".new" // the old config stays until the new one is complete
	defer os.Remove(tmp)
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return err
	}
	if coordinator != "" {
		if _, err := Manage(ctx, tmp, coordinator); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	_ = os.Remove(s.statePath(name)) // the cached answer may belong to the replaced config's peer
	slog.Info("config imported", "config", name)
	if s.settings.Active == "" {
		s.settings.Active = name
		return s.saveLocked()
	}
	if s.run != nil && s.run.name == name {
		s.stopLocked()
		s.startLocked()
	}
	return nil
}

// export returns config name's file, private key included, for editing.
func (s *Service) export(name string, admin bool) (string, error) {
	if !admin {
		return "", errors.New("only an administrator account can edit a config: it holds the private key")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	path, err := s.existing(name)
	if err != nil {
		return "", err
	}
	raw, err := os.ReadFile(path)
	return string(raw), err
}

func (s *Service) Remove(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	path, err := s.existing(name)
	if err != nil {
		return err
	}
	if s.settings.Active == name {
		s.settings = settings{Strategy: s.settings.Strategy}
		s.stopLocked()
		if err := s.saveLocked(); err != nil {
			return err
		}
	}
	_ = os.Remove(s.statePath(name))
	slog.Info("config removed", "config", name)
	return os.Remove(path)
}

// Connect makes name ("" = the active config) the active config and brings it up.
func (s *Service) Connect(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if name == "" {
		name = s.settings.Active
	}
	if name == "" {
		return errors.New("no config: import one first")
	}
	if _, err := s.existing(name); err != nil {
		return err
	}
	s.settings.Active, s.settings.Connected = name, true
	if err := s.saveLocked(); err != nil {
		return err
	}
	s.startLocked()
	return nil
}

func (s *Service) Disconnect() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settings.Connected = false
	s.stopLocked()
	return s.saveLocked()
}

// SetStrategy chooses the transport of every config. The running one switches within a health round, with a new
// session.
func (s *Service) SetStrategy(name string) error {
	if err := ValidStrategy(name); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settings.Strategy = name
	s.strategy.Store(name)
	slog.Info("transport chosen", "transport", name)
	return s.saveLocked()
}

func (s *Service) Status() *Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.run != nil {
		select {
		case err := <-s.run.done: // it failed on its own
			s.run, s.runErr = nil, "stopped"
			if err != nil {
				s.runErr = err.Error()
			}
			s.live.Store(nil)
		default:
		}
	}
	st := &Status{Config: s.settings.Active, Connected: s.settings.Connected, Error: s.runErr,
		Strategy: s.settings.Strategy}
	if l := s.live.Load(); l != nil {
		st.Live = *l
	}
	if s.run != nil {
		if p, err := devicePeer(); err == nil {
			st.Rx, st.Tx, st.Handshake = p.ReceiveBytes, p.TransmitBytes, p.LastHandshakeTime
		}
	}
	if cfg, err := s.config(st.Config); err == nil {
		st.Managed = cfg.Managed()
	}
	return st
}

func (s *Service) List() ([]ConfigInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	files, err := filepath.Glob(s.configPath("*"))
	if err != nil {
		return nil, err
	}
	var out []ConfigInfo
	for _, f := range files {
		info := ConfigInfo{Name: ConfigName(f)}
		info.Active = info.Name == s.settings.Active
		if cfg, err := s.config(info.Name); err == nil {
			info.Endpoint, info.Coordinator = cfg.PeerEndpoint, cfg.Coordinator
		}
		out = append(out, info)
	}
	return out, nil
}

// log is what the service's log has after offset, at most its last logTail bytes from a whole line, and the log's
// size. An offset past the end (the log was rotated) reads its end again. It holds no keys: any local user may read
// it.
func (s *Service) log(offset int64) (string, int64, error) {
	f, err := os.Open(filepath.Join(s.dir, LogName))
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	size := fi.Size()
	if offset > size {
		offset = 0
	}
	start := max(offset, size-logTail, 0)
	raw, err := io.ReadAll(io.NewSectionReader(f, start, size-start))
	if err != nil {
		return "", 0, err
	}
	if start > offset { // skipped into the middle of a line
		if i := bytes.IndexByte(raw, '\n'); i >= 0 {
			raw = raw[i+1:]
		}
	}
	return string(raw), size, nil
}

// callCoordinator polls the active config's coordinator, or sets its exit, outside the lock.
func (s *Service) callCoordinator(ctx context.Context, exit *string) (*clientapi.PollResponse, error) {
	s.mu.Lock()
	name := s.settings.Active
	s.mu.Unlock()
	if name == "" {
		return nil, errors.New("no config: import one first")
	}
	cfg, err := s.config(name)
	if err != nil {
		return nil, err
	}
	c, err := NewCoordinator(cfg)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if exit == nil {
		return c.Poll(ctx, s.version)
	}
	resp, err := ChooseExit(ctx, c, s.version, *exit)
	if err == nil {
		select { // the running config applies it at once
		case s.pollNow <- struct{}{}:
		default:
		}
	}
	return resp, err
}

// Handle answers req; admin tells whether the caller's account is an administrator, one who could read the config
// files anyway.
func (s *Service) Handle(ctx context.Context, req Request, admin func() bool) Response {
	var resp Response
	var err error
	switch req.Cmd {
	case "status":
		resp.Status = s.Status()
	case "list":
		resp.Configs, err = s.List()
	case "import":
		err = s.Import(ctx, req.Name, req.Content, req.Coordinator)
	case "remove":
		err = s.Remove(req.Name)
	case "connect":
		err = s.Connect(req.Name)
	case "disconnect":
		err = s.Disconnect()
	case "poll":
		resp.Poll, err = s.callCoordinator(ctx, nil)
	case "exit-set":
		resp.Poll, err = s.callCoordinator(ctx, &req.Exit)
	case "transport-set":
		err = s.SetStrategy(req.Transport)
	case "export":
		resp.Content, err = s.export(req.Name, admin())
	case "log":
		resp.Content, resp.Offset, err = s.log(req.Offset)
	default:
		err = fmt.Errorf("unknown request %q", req.Cmd)
	}
	if err != nil {
		resp.Error = err.Error()
	}
	return resp
}

// readLine reads a whole JSON line (1 MiB at most): the named pipe has no buffer, so a writer blocks until every
// byte, the newline included, is read.
func readLine(r io.Reader, v any) error {
	line, err := bufio.NewReader(io.LimitReader(r, 1<<20)).ReadBytes('\n')
	if err != nil {
		return err
	}
	return json.Unmarshal(line, v)
}

// Answer reads one request from conn and writes the answer, each a JSON line.
func (s *Service) Answer(ctx context.Context, conn io.ReadWriter, admin func() bool) error {
	var req Request
	if err := readLine(conn, &req); err != nil {
		return err
	}
	return json.NewEncoder(conn).Encode(s.Handle(ctx, req, admin))
}

// Ask sends req on conn and returns the answer; an answer with an error returns it as error.
func Ask(conn io.ReadWriter, req Request) (*Response, error) {
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, err
	}
	var resp Response
	if err := readLine(conn, &resp); err != nil {
		return nil, err
	}
	if resp.Error != "" {
		return nil, errors.New(resp.Error)
	}
	return &resp, nil
}

// ErrNoService: the service's pipe does not answer (not installed, stopped, or not Windows).
var ErrNoService = errors.New("the wgp-client service does not answer")

// Call sends one request to the service over its pipe.
func Call(req Request) (*Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialPipe(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoService, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Minute))
	return Ask(conn, req)
}
