//go:build !windows

package wgpclient

import (
	"context"
	"errors"
	"net"
)

// dialPipe: on Linux the service runs one config, and the commands read it directly.
func dialPipe(context.Context) (net.Conn, error) {
	return nil, errors.New("the service API (status, list, import, ...) is Windows only")
}
