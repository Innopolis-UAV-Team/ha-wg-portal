//go:build !linux

package wgpclient

import (
	"errors"
	"net/netip"
)

// shortcut: client mode runs on Linux only; the Windows tunnel (wireguard.exe tunnel service) is phase 6.
type noTunnel struct{}

var errNoClientMode = errors.New("client mode runs on Linux only for now")

func newTunnel(*Config) tunnel { return noTunnel{} }

func (noTunnel) apply(tunnelSpec, bool) error      { return errNoClientMode }
func (noTunnel) endpoint() (netip.AddrPort, error) { return netip.AddrPort{}, errNoClientMode }
func (noTunnel) localPrefixes() []netip.Prefix     { return nil }
func (noTunnel) remove() error                     { return nil }
