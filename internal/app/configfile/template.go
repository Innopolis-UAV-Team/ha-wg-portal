package configfile

import (
	"bytes"
	"embed"
	"fmt"
	"io"
	"text/template"

	"github.com/h44z/wg-portal/internal/domain"
	"github.com/h44z/wg-portal/pkg/clientapi"
)

//go:embed tpl_files/*
var TemplateFiles embed.FS

// TemplateHandler is responsible for rendering the WireGuard configuration files
// based on the provided templates.
type TemplateHandler struct {
	templates *template.Template
}

func newTemplateHandler() (*TemplateHandler, error) {
	tplFuncs := template.FuncMap{
		"CidrsToString": domain.CidrsToString,
	}

	templateCache, err := template.New("WireGuard").Funcs(tplFuncs).ParseFS(TemplateFiles, "tpl_files/*.tpl")
	if err != nil {
		return nil, err
	}

	handler := &TemplateHandler{
		templates: templateCache,
	}

	return handler, nil
}

// GetInterfaceConfig returns the rendered configuration file for a WireGuard interface.
func (c TemplateHandler) GetInterfaceConfig(cfg *domain.Interface, peers []domain.Peer) (io.Reader, error) {
	var tplBuff bytes.Buffer

	err := c.templates.ExecuteTemplate(&tplBuff, "wg_interface.tpl", map[string]any{
		"Interface": cfg,
		"Peers":     peers,
		"Portal": map[string]any{
			"Version": "unknown",
		},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to execute interface template for %s: %w", cfg.Identifier, err)
	}

	return &tplBuff, nil
}

// ManagedClient holds the comment lines wgp-client reads from a peer config, see docs/design/jumpers.md.
type ManagedClient struct {
	Coordinator    string // the coordinator URL
	CoordinatorIps []string
	CoordinatorKey string // base64 X25519 public key

	// with transports, the client also gets the jumpers: a network that blocks plain WireGuard may block the poll too
	Jumpers    []string // "<node id> <ip>:<port> <TLS host or ->"
	JumperIp   string   // their tunnel address
	Transports []clientapi.Transport
}

// GetPeerConfig returns the rendered configuration file for a WireGuard peer. awg is the profile for an AmneziaWG
// app; it and managed may be nil.
func (c TemplateHandler) GetPeerConfig(peer *domain.Peer, style string, awg map[string]string,
	managed *ManagedClient) (io.Reader, error) {
	if err := peer.ValidateKeys(); err != nil {
		return nil, err
	}

	var tplBuff bytes.Buffer

	err := c.templates.ExecuteTemplate(&tplBuff, "wg_peer.tpl", map[string]any{
		"Style":   style,
		"Peer":    peer,
		"Awg":     awg,
		"Managed": managed,
		"Portal": map[string]any{
			"Version": "unknown",
		},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to execute peer template for %s: %w", peer.Identifier, err)
	}

	return &tplBuff, nil
}
