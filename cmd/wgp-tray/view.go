//go:build windows

package main

import (
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/h44z/wg-portal/internal/clientapi"
	"github.com/h44z/wg-portal/internal/wgpclient"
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
	if st.SplitTunnel || st.AssignedExit == clientapi.ExitNone {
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
	if e := exitInUse(st); e != "" {
		l = append(l, "Exit: "+e)
	}
	if st.Error != "" {
		l = append(l, "Error: "+st.Error)
	}
	return l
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

// report is the status window's text: the status lines, the nodes and the exits.
func report(s state) string {
	var b strings.Builder
	b.WriteString(strings.Join(s.lines(), "\n") + "\n")
	if s.st == nil {
		return b.String()
	}
	w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	if len(s.st.Jumpers) > 0 {
		fmt.Fprintln(w, "\nNODE\tADDRESS\tHEALTHY\t")
		for _, j := range s.st.Jumpers {
			var notes []string
			if strings.HasPrefix(s.st.Jumper, j.NodeId+" ") {
				notes = append(notes, "in use")
			}
			if j.Draining {
				notes = append(notes, "draining")
			}
			fmt.Fprintf(w, "%s\t%s:%d\t%v\t%s\n", j.NodeId, j.Ip, j.Port, j.Healthy, strings.Join(notes, ", "))
		}
	}
	if len(s.st.Exits) > 0 {
		fmt.Fprintln(w, "\nEXIT\tTUNNEL IP\tLEAVES FROM\tHEALTHY\t")
		for _, e := range s.st.Exits {
			var notes []string
			if e.IsDefault {
				notes = append(notes, "default")
			}
			if e.PeerId == s.st.AssignedExit {
				notes = append(notes, "yours")
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%v\t%s\n", e.Name, e.TunnelIp, or(e.EgressIp, "-"), e.Healthy, strings.Join(notes, ", "))
		}
	}
	_ = w.Flush()
	return b.String()
}

func or(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}
