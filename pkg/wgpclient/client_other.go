//go:build !linux && !windows

package wgpclient

import (
	"errors"
	"net/netip"
)

// Client mode runs on Linux (client_linux.go) and Windows (client_windows.go) only.
type noTunnel struct{}

var errNoClientMode = errors.New("client mode runs on Linux and Windows only")

func newTunnel(*Config) Tunnel { return noTunnel{} }

func (noTunnel) Apply(TunnelSpec, bool) error      { return errNoClientMode }
func (noTunnel) Endpoint() (netip.AddrPort, error) { return netip.AddrPort{}, errNoClientMode }
func (noTunnel) LocalPrefixes() []netip.Prefix     { return nil }
func (noTunnel) Remove() error                     { return nil }
