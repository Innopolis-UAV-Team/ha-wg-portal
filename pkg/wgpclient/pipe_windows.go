package wgpclient

import (
	"context"
	"fmt"
	"net"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// PipePath is the service's API (docs/design/wgp-client-gui.md).
const PipePath = `\\.\pipe\wgp-client`

// dialPipe connects to the service's pipe, refusing a pipe that SYSTEM does not own.
func dialPipe(ctx context.Context) (net.Conn, error) {
	conn, err := winio.DialPipeAccess(ctx, PipePath, windows.GENERIC_READ|windows.FILE_WRITE_DATA)
	if err != nil {
		return nil, err
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(conn.(interface{ Fd() uintptr }).Fd()),
		windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err == nil {
		var owner *windows.SID
		if owner, _, err = sd.Owner(); err == nil && !owner.IsWellKnown(windows.WinLocalSystemSid) {
			err = fmt.Errorf("owned by %s, not SYSTEM", owner)
		}
	}
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("pipe %s: %w", PipePath, err)
	}
	return conn, nil
}
