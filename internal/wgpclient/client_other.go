//go:build !linux && !windows

package wgpclient

import (
	"errors"
	"net/netip"
)

// Client mode runs on Linux (client_linux.go) and Windows (client_windows.go) only.
type noTunnel struct{}

var errNoClientMode = errors.New("client mode runs on Linux and Windows only")

func newTunnel(*Config) tunnel { return noTunnel{} }

func (noTunnel) apply(tunnelSpec, bool) error      { return errNoClientMode }
func (noTunnel) endpoint() (netip.AddrPort, error) { return netip.AddrPort{}, errNoClientMode }
func (noTunnel) localPrefixes() []netip.Prefix     { return nil }
func (noTunnel) remove() error                     { return nil }
