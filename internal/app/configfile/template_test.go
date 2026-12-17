package configfile

import (
	"io"
	"strings"
	"testing"

	"github.com/h44z/wg-portal/internal/domain"
)

func TestGetPeerConfigManagedLines(t *testing.T) {
	h, err := newTemplateHandler()
	if err != nil {
		t.Fatal(err)
	}
	render := func(managed *ManagedClient) string {
		r, err := h.GetPeerConfig(&domain.Peer{Identifier: "peer"}, domain.ConfigStyleWgQuick, nil, managed)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(r)
		return strings.ReplaceAll(string(raw), "\r\n", "\n") // the template may be checked out with CRLF
	}

	if out := render(nil); strings.Contains(out, "wgp-coordinator") {
		t.Fatalf("no coordinator key, but managed lines rendered:\n%s", out)
	}
	out := render(&ManagedClient{Coordinator: "https://portal.example.com",
		CoordinatorIps: []string{"203.0.113.10", "203.0.113.11"}, CoordinatorKey: "a2V5"})
	want := "# wgp-coordinator = https://portal.example.com\n" +
		"# wgp-coordinator-ip = 203.0.113.10\n" +
		"# wgp-coordinator-ip = 203.0.113.11\n" +
		"# wgp-coordinator-key = a2V5\n\n[Interface]"
	if !strings.Contains(out, want) {
		t.Fatalf("managed lines missing, got:\n%s", out)
	}
}
