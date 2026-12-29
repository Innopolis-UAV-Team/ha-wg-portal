//go:build !linux || android

package wgpclient

import (
	"errors"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

func applyExit(*Config, *clientapi.PollResponse) error {
	return errors.New("exit mode runs on Linux only")
}

func removeExit() error { return nil }
