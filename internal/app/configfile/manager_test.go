package configfile

import (
	"context"
	"errors"
	"testing"

	"github.com/h44z/wg-portal/internal/domain"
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
