// wgp-client-sign signs a wgp-client setup for the update check (docs/design/wgp-client-gui.md, updates).
//
//	wgp-client-sign -genkey <file>    writes a new private key to file, prints its public key
//	wgp-client-sign <version> <setup> writes version.json next to setup, signed with $WGP_CLIENT_SIGNING_KEY
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	"github.com/h44z/wg-portal/internal/wgpclient"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "wgp-client-sign:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: wgp-client-sign -genkey <file> | <version> <setup>")
	}
	if args[0] == "-genkey" {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(args[1], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err := f.WriteString(base64.StdEncoding.EncodeToString(priv.Seed()) + "\n"); err != nil {
			return err
		}
		fmt.Println(base64.StdEncoding.EncodeToString(pub))
		return nil
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv("WGP_CLIENT_SIGNING_KEY")))
	if err != nil {
		return fmt.Errorf("WGP_CLIENT_SIGNING_KEY: %w", err)
	}
	return wgpclient.SignRelease(seed, args[0], args[1])
}
