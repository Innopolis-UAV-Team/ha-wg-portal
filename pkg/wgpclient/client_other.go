//go:build !linux || android

package wgpclient

import (
	"errors"
	"net/netip"
)

// On its own, client mode runs on Linux only (client_linux.go); elsewhere the host brings the tunnel (Hooks.Tunnel).
type noTunnel struct{}

var errNoClientMode = errors.New("client mode runs on Linux only; on Windows and Android use InnoAccess")

func newTunnel(*Config, string, bool) Tunnel { return noTunnel{} }

func (noTunnel) Apply(TunnelSpec, bool) error        { return errNoClientMode }
func (noTunnel) Endpoint() (netip.AddrPort, error)   { return netip.AddrPort{}, errNoClientMode }
func (noTunnel) Traffic() (rx, tx uint64, err error) { return 0, 0, errNoClientMode }
func (noTunnel) LocalPrefixes() []netip.Prefix       { return nil }
func (noTunnel) Remove() error                       { return nil }
