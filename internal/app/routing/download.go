package routing

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

// downloadServer serves zeros on the server interface addresses, to measure the throughput of a tunnel (the probes of our
// own hosts and the clients' speed test, docs/design/telemetry.md). Only peers reach these addresses.
type downloadServer struct {
	srv       *http.Server
	slots     chan struct{}
	listeners map[netip.Addr]net.Listener // apply loop only
}

const (
	maxDownloads    = 8 // at a time
	downloadTimeout = 30 * time.Second
)

func newDownloadServer() *downloadServer {
	d := &downloadServer{slots: make(chan struct{}, maxDownloads), listeners: map[netip.Addr]net.Listener{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+clientapi.DownloadPath, d.serve)
	d.srv = &http.Server{Handler: mux, ReadTimeout: 5 * time.Second, WriteTimeout: downloadTimeout,
		IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4 << 10}
	return d
}

// Sync listens on addrs and stops listening elsewhere, like the DNS forwarder's.
func (d *downloadServer) Sync(addrs []netip.Addr) {
	want := map[netip.Addr]bool{}
	for _, a := range addrs {
		want[a] = true
		if d.listeners[a] != nil {
			continue
		}
		l, err := net.Listen("tcp", netip.AddrPortFrom(a, clientapi.DownloadPort).String())
		if err != nil {
			slog.Debug("routing: speed test cannot listen yet, retrying later", "addr", a, "error", err)
			continue
		}
		d.listeners[a] = l
		go func() { _ = d.srv.Serve(l) }() // until l is closed
	}
	for a, l := range d.listeners {
		if !want[a] {
			_ = l.Close()
			delete(d.listeners, a)
		}
	}
}

func (d *downloadServer) serve(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.ParseInt(r.URL.Query().Get("bytes"), 10, 64)
	if err != nil || n < 1 || n > clientapi.MaxDownload {
		http.Error(w, "bytes: want 1 to "+strconv.Itoa(clientapi.MaxDownload), http.StatusBadRequest)
		return
	}
	select {
	case d.slots <- struct{}{}:
		defer func() { <-d.slots }()
	default:
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	_, _ = io.CopyN(w, zeros{}, n)
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
