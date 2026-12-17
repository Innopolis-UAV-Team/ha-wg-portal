//go:build windows

package main

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/h44z/wg-portal/pkg/clientapi"
	"github.com/h44z/wg-portal/pkg/wgpclient"
)

// state is what the tray last heard from the service.
type state struct {
	st      *wgpclient.Status // nil when the service does not answer
	configs []wgpclient.ConfigInfo
	err     error
}

const (
	lookOff  = iota // disconnected, or the service does not answer
	lookBusy        // connecting, failing, or without an exit
	lookOn
)

func (s state) look() int {
	switch {
	case s.st == nil || !s.st.Connected:
		return lookOff
	case s.st.Error != "" || s.st.Jumper == "" || s.st.SplitTunnel:
		return lookBusy
	}
	return lookOn
}

// exitInUse is the exit the client's traffic leaves through, "" before the coordinator's first answer.
func exitInUse(st *wgpclient.Status) string {
	if !st.Managed || len(st.Exits) == 0 {
		return ""
	}
	if st.SplitTunnel || !st.FullTunnel {
		return "none (split tunnel)"
	}
	for _, e := range st.Exits {
		if e.PeerId == st.AssignedExit || st.AssignedExit == "" && e.IsDefault {
			return e.Name + " (" + or(e.EgressIp, e.TunnelIp) + ")"
		}
	}
	return "none (split tunnel)" // no default exit
}

// lines are the status lines of the menu and the tooltip.
func (s state) lines() []string {
	switch {
	case errors.Is(s.err, wgpclient.ErrNoService):
		return []string{"Service not running"}
	case s.err != nil:
		return []string{"Service: " + s.err.Error()}
	case s.st.Config == "":
		return []string{"No config: Configs, Add config..."}
	}
	st := s.st
	l := []string{st.Config + ": " + map[int]string{lookOff: "disconnected", lookBusy: "connecting", lookOn: "connected"}[s.look()]}
	if !st.Connected {
		return l
	}
	if st.Jumper != "" {
		l = append(l, "Node: "+st.Jumper)
	}
	if st.Transport == clientapi.TransportAwg {
		l = append(l, "Over AmneziaWG")
	} else if st.Strategy == clientapi.TransportAwg {
		l = append(l, "Over WireGuard: the nodes do not offer AmneziaWG")
	}
	if e := exitInUse(st); e != "" {
		l = append(l, "Exit: "+e)
	}
	if st.Error != "" {
		l = append(l, "Error: "+st.Error)
	}
	if !st.Handshake.IsZero() || st.Rx+st.Tx > 0 { // last: the tooltip cuts what does not fit
		l = append(l, "Transfer: "+size(st.Rx)+" received, "+size(st.Tx)+" sent")
	}
	if !st.Handshake.IsZero() {
		l = append(l, "Handshake: "+time.Since(st.Handshake).Round(time.Second).String()+" ago")
	}
	return l
}

// size is n bytes as wg show prints them: 1.23 MiB.
func size(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	f, unit := float64(n)/1024, 0
	for ; f >= 1024 && unit < 3; unit++ {
		f /= 1024
	}
	return fmt.Sprintf("%.2f %ciB", f, "KMGT"[unit])
}

// notices are the balloon texts for what changed from old to s.
func notices(old, s state) []string {
	switch {
	case old.st != nil && s.st == nil:
		return []string{"The wgp-client service stopped"}
	case s.st == nil:
		return nil
	case !s.st.Connected:
		if old.st != nil && old.st.Connected {
			return []string{"Disconnected"}
		}
		return nil
	case old.st == nil || !old.st.Connected || old.st.Config != s.st.Config:
		return []string{"Connected: " + s.st.Config}
	}
	var n []string
	o, st := old.st, s.st
	if o.Jumper != "" && st.Jumper != "" && o.Jumper != st.Jumper {
		n = append(n, "Node switch: "+st.Jumper)
	}
	if !o.SplitTunnel && st.SplitTunnel {
		n = append(n, "No exit: split tunnel until an exit is back")
	} else if o.SplitTunnel && !st.SplitTunnel {
		n = append(n, "Exit back: full tunnel")
	} else if e := exitInUse(st); exitInUse(o) != "" && e != "" && e != exitInUse(o) {
		n = append(n, "Exit: "+e)
	}
	if st.Error != "" && st.Error != o.Error {
		n = append(n, "Error: "+st.Error)
	}
	return n
}

// details are the Status submenu: the nodes and the exits with their health.
func (s state) details() []string {
	if s.st == nil {
		return nil
	}
	health := map[bool]string{true: "healthy", false: "not answering"}
	var l []string
	for _, j := range s.st.Jumpers {
		notes := []string{fmt.Sprintf("%s:%d", j.Ip, j.Port), health[j.Healthy]}
		if strings.HasPrefix(s.st.Jumper, j.NodeId+" ") {
			notes = append(notes, "in use")
		}
		if j.Draining {
			notes = append(notes, "draining")
		}
		l = append(l, "Node "+j.NodeId+": "+strings.Join(notes, ", "))
	}
	for _, e := range s.st.Exits {
		notes := []string{e.TunnelIp, "leaves from " + or(e.EgressIp, "?"), health[e.Healthy]}
		if e.IsDefault {
			notes = append(notes, "default")
		}
		if e.PeerId == s.st.AssignedExit {
			notes = append(notes, "yours")
		}
		l = append(l, "Exit "+e.Name+": "+strings.Join(notes, ", "))
	}
	return l
}

func or(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}
