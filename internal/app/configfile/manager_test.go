package configfile

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/h44z/wg-portal/internal/config"
	"github.com/h44z/wg-portal/internal/domain"
	"github.com/h44z/wg-portal/pkg/clientapi"
)

type exitRepo struct{ WireguardDatabaseRepo }

func (exitRepo) GetExitCandidates(context.Context, domain.InterfaceIdentifier) ([]domain.ExitCandidate, error) {
	return []domain.ExitCandidate{{InterfaceIdentifier: "wg0", PeerIdentifier: "exit"}}, nil
}

// The owner of an exit peer must be an admin (routing admission); a demoted owner still cannot download it.
func TestExitConfigAdminOnly(t *testing.T) {
	m := Manager{wg: exitRepo{}}
	user := domain.SetUserInfo(context.Background(), &domain.ContextUserInfo{Id: "bob"})
	admin := domain.SetUserInfo(context.Background(), &domain.ContextUserInfo{Id: "root", IsAdmin: true})
	exit := &domain.Peer{Identifier: "exit", InterfaceIdentifier: "wg0", UserIdentifier: "bob"}
	own := &domain.Peer{Identifier: "own", InterfaceIdentifier: "wg0", UserIdentifier: "bob"}

	if err := m.validatePeerConfigAccess(user, exit); !errors.Is(err, domain.ErrNoPermission) {
		t.Fatalf("user downloads an exit config: %v", err)
	}
	if err := m.validatePeerConfigAccess(user, own); err != nil {
		t.Fatalf("user cannot download own config: %v", err)
	}
	if err := m.validatePeerConfigAccess(admin, exit); err != nil {
		t.Fatalf("admin cannot download an exit config: %v", err)
	}
}

var transportKeys, _ = domain.NewFreshKeypair()

type transportRepo struct{ exitRepo }

func (transportRepo) GetPeer(context.Context, domain.PeerIdentifier) (*domain.Peer, error) {
	p := &domain.Peer{Identifier: "p", InterfaceIdentifier: "wg0", Endpoint: domain.NewConfigOption("a.example.com:41489", true)}
	p.Interface.KeyPair = transportKeys
	return p, nil
}

func (transportRepo) GetInterface(_ context.Context, id domain.InterfaceIdentifier) (*domain.Interface, error) {
	return &domain.Interface{Identifier: id, ListenPort: 51820, PeerDefEndpoint: "vpn.example.com:41489",
		Addresses:  []domain.Cidr{{Cidr: "10.11.12.1/24", Addr: "10.11.12.1", NetLength: 24}},
		Transports: []clientapi.Transport{{Kind: "awg", Port: 51801, Awg: map[string]string{"S1": "12", "Jc": "4"}}}}, nil
}

func (transportRepo) GetHaState(context.Context) (*domain.HaState, error) {
	return &domain.HaState{CoordinatorPublicKey: "a2V5"}, nil
}

func (transportRepo) GetHaNodes(context.Context) ([]domain.HaNode, error) {
	return []domain.HaNode{{NodeId: "alfa", PublicIp: "203.0.113.1"}, {NodeId: "bravo", PublicIp: "2001:db8::1",
		ExtraIps: []string{"198.51.100.2", "2001:db8::2"}}}, nil
}

// TestTransportConfigs: the managed config lists the jumpers and transports; the AmneziaWG one is for an app.
func TestTransportConfigs(t *testing.T) {
	tpl, err := newTemplateHandler()
	if err != nil {
		t.Fatal(err)
	}
	m := Manager{wg: transportRepo{}, cfg: &config.Config{}, tplHandler: tpl}
	admin := domain.SetUserInfo(context.Background(), &domain.ContextUserInfo{Id: "root", IsAdmin: true})
	render := func(style string) string {
		r, err := m.GetPeerConfig(admin, "p", style)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(r)
		return strings.ReplaceAll(string(raw), "\r\n", "\n")
	}

	managed := render(domain.ConfigStyleWgQuick)
	for _, want := range []string{"# wgp-jumper = alfa 203.0.113.1:41489 -\n# wgp-jumper = bravo [2001:db8::1]:41489 - 198.51.100.2,2001:db8::2\n" +
		"# wgp-jumper-ip = 10.11.12.1\n# wgp-transport = awg 51801 Jc=4 S1=12\n\n[Interface]", "Endpoint = a.example.com:41489\n"} {
		if !strings.Contains(managed, want) {
			t.Errorf("missing %q in:\n%s", want, managed)
		}
	}
	app := render(domain.ConfigStyleAwg)
	for _, want := range []string{"PrivateKey = " + transportKeys.PrivateKey + "\nJc = 4\nS1 = 12\nAddress", "Endpoint = a.example.com:51801\n"} {
		if !strings.Contains(app, want) {
			t.Errorf("missing %q in:\n%s", want, app)
		}
	}
	if strings.Contains(app, "wgp-") {
		t.Errorf("managed lines in the AmneziaWG config:\n%s", app)
	}
	if _, err := m.GetPeerConfigQrCode(admin, "p", domain.ConfigStyleAwg); err != nil {
		t.Error(err)
	}
}
