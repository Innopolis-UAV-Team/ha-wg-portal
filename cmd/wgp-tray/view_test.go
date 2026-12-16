//go:build windows

package main

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/h44z/wg-portal/internal/clientapi"
	"github.com/h44z/wg-portal/internal/wgpclient"
)

func TestView(t *testing.T) {
	exits := []clientapi.Exit{
		{PeerId: "pa", Name: "exit-a", TunnelIp: "10.0.0.2", Healthy: true, IsDefault: true, EgressIp: "1.1.1.1"},
		{PeerId: "pb", Name: "exit-b", TunnelIp: "10.0.0.3"},
	}
	on := func(jumper, assigned string, split bool) state {
		return state{st: &wgpclient.Status{Config: "home", Managed: true, Connected: true, Live: wgpclient.Live{
			Jumper: jumper, Exits: exits, AssignedExit: assigned, SplitTunnel: split, FullTunnel: assigned != clientapi.ExitNone,
			Jumpers: []clientapi.Jumper{{NodeId: "alfa", Ip: "1.2.3.4", Port: 51820, Healthy: true}, {NodeId: "bravo", Draining: true}},
		}}}
	}
	down := state{err: fmt.Errorf("%w: no pipe", wgpclient.ErrNoService)}
	off := state{st: &wgpclient.Status{Config: "home", Managed: true}}
	a := on("alfa (1.2.3.4:51820)", "", false)

	for _, c := range []struct {
		name    string
		old, s  state
		look    int
		lines   []string
		notices []string
		details string
	}{
		{"service down", a, down, lookOff, []string{"Service not running"}, []string{"The wgp-client service stopped"}, ""},
		{"connect", off, a, lookOn, []string{"home: connected", "Node: alfa (1.2.3.4:51820)", "Exit: exit-a (1.1.1.1)"},
			[]string{"Connected: home"}, "Node alfa: 1.2.3.4:51820, healthy, in use"},
		{"disconnect", a, off, lookOff, []string{"home: disconnected"}, []string{"Disconnected"}, ""},
		{"connecting", off, on("", "", false), lookBusy, []string{"home: connecting", "Exit: exit-a (1.1.1.1)"}, []string{"Connected: home"}, ""},
		{"node switch", a, on("bravo (5.6.7.8:51820)", "", false), lookOn, nil, []string{"Node switch: bravo (5.6.7.8:51820)"}, "Node bravo: :0, not answering, in use, draining"},
		{"exit switch", a, on("alfa (1.2.3.4:51820)", "pb", false), lookOn, nil, []string{"Exit: exit-b (10.0.0.3)"}, "Exit exit-b: 10.0.0.3, leaves from ?, not answering, yours"},
		{"no exit", a, on("alfa (1.2.3.4:51820)", "", true), lookBusy, nil, []string{"No exit: split tunnel until an exit is back"}, ""},
		{"exit none", a, on("alfa (1.2.3.4:51820)", clientapi.ExitNone, false), lookOn,
			[]string{"home: connected", "Node: alfa (1.2.3.4:51820)", "Exit: none (split tunnel)"}, []string{"Exit: none (split tunnel)"}, ""},
		{"no change", a, a, lookOn, nil, nil, "Exit exit-a: 10.0.0.2, leaves from 1.1.1.1, healthy, default"},
		{"first answer", state{}, down, lookOff, nil, nil, ""},
		{"split config", off, state{st: &wgpclient.Status{Config: "home", Managed: true, Connected: true, Live: wgpclient.Live{
			Jumper: "alfa (1.2.3.4:51820)", Exits: exits}, Rx: 1536, Tx: 3 << 30, Handshake: time.Now().Add(-12 * time.Second)}},
			lookOn, []string{"home: connected", "Node: alfa (1.2.3.4:51820)", "Exit: none (split tunnel)",
				"Transfer: 1.50 KiB received, 3.00 GiB sent", "Handshake: 12s ago"}, []string{"Connected: home"}, ""},
	} {
		if got := c.s.look(); got != c.look {
			t.Errorf("%s: look %d, want %d", c.name, got, c.look)
		}
		if got := c.s.lines(); c.lines != nil && !slices.Equal(got, c.lines) {
			t.Errorf("%s: lines %q, want %q", c.name, got, c.lines)
		}
		if got := notices(c.old, c.s); !slices.Equal(got, c.notices) {
			t.Errorf("%s: notices %q, want %q", c.name, got, c.notices)
		}
		if got := c.s.details(); c.details != "" && !slices.Contains(got, c.details) {
			t.Errorf("%s: details lack %q: %q", c.name, c.details, got)
		}
	}
}
