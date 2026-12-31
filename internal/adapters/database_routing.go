package adapters

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/h44z/wg-portal/internal/domain"
)

// region routing

// GetExitCandidates returns the exit candidates of an interface, or of all interfaces if id is empty. Rows of
// deleted peers are skipped: a key rotation deletes the peer before RenameExitCandidatePeer re-keys its row.
func (r *SqlRepo) GetExitCandidates(ctx context.Context, id domain.InterfaceIdentifier) (
	[]domain.ExitCandidate,
	error,
) {
	var candidates []domain.ExitCandidate
	q := r.db.WithContext(ctx).Model(&domain.ExitCandidate{}).Select("exit_candidates.*").
		Joins("JOIN peers ON peers.identifier = exit_candidates.peer_identifier AND " +
			"peers.interface_identifier = exit_candidates.interface_identifier").
		Order("exit_candidates.created_at, exit_candidates.peer_identifier")
	if id != "" {
		q = q.Where("exit_candidates.interface_identifier = ?", id)
	}
	err := q.Find(&candidates).Error
	return candidates, err
}

// RenameExitCandidatePeer moves the candidate rows of a peer to its new identifier (public key rotation).
func (r *SqlRepo) RenameExitCandidatePeer(ctx context.Context, oldId, newId domain.PeerIdentifier) error {
	return r.db.WithContext(ctx).Model(&domain.ExitCandidate{}).Where("peer_identifier = ?", oldId).
		Update("peer_identifier", newId).Error
}

// UpdateExitCandidatePoll records the poll of an exit: its source IP and the time.
func (r *SqlRepo) UpdateExitCandidatePoll(ctx context.Context, id domain.PeerIdentifier, egressIp string,
	at time.Time) error {
	return r.db.WithContext(ctx).Model(&domain.ExitCandidate{}).Where("peer_identifier = ?", id).
		Updates(map[string]any{"egress_ip": egressIp, "last_poll_at": at}).Error
}

// ReplaceExitCandidates replaces all exit candidates of an interface in one transaction.
func (r *SqlRepo) ReplaceExitCandidates(
	ctx context.Context,
	id domain.InterfaceIdentifier,
	candidates []domain.ExitCandidate,
) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("interface_identifier = ?", id).Delete(&domain.ExitCandidate{}).Error; err != nil {
			return err
		}
		if len(candidates) == 0 {
			return nil
		}
		return tx.Create(&candidates).Error
	})
}

// GetRoutingLists returns all lists ordered by name; Content is only loaded if withContent is set.
func (r *SqlRepo) GetRoutingLists(ctx context.Context, withContent bool) ([]domain.RoutingList, error) {
	var lists []domain.RoutingList
	q := r.db.WithContext(ctx).Order("name, id")
	if !withContent {
		q = q.Omit("content")
	}
	err := q.Find(&lists).Error
	return lists, err
}

func (r *SqlRepo) GetRoutingList(ctx context.Context, id string) (*domain.RoutingList, error) {
	var list domain.RoutingList
	err := r.db.WithContext(ctx).First(&list, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &list, nil
}

func (r *SqlRepo) SaveRoutingList(ctx context.Context, list *domain.RoutingList) error {
	return r.db.WithContext(ctx).Save(list).Error
}

func (r *SqlRepo) DeleteRoutingList(ctx context.Context, id string) error {
	res := r.db.WithContext(ctx).Delete(&domain.RoutingList{}, "id = ?", id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// GetRealms returns the realms of all interfaces with their users, ordered by name.
func (r *SqlRepo) GetRealms(ctx context.Context) ([]domain.Realm, error) {
	var realms []domain.Realm
	if err := r.db.WithContext(ctx).Order("name, id").Find(&realms).Error; err != nil {
		return nil, err
	}
	var users []domain.RealmUser
	if err := r.db.WithContext(ctx).Order("user_identifier").Find(&users).Error; err != nil {
		return nil, err
	}
	for i := range realms {
		for _, u := range users {
			if u.RealmId == realms[i].Id {
				realms[i].Users = append(realms[i].Users, u.UserIdentifier)
			}
		}
	}
	return realms, nil
}

// SaveRealm creates or updates a realm and replaces its users.
func (r *SqlRepo) SaveRealm(ctx context.Context, realm *domain.Realm) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Save(realm).Error; err != nil {
			return err
		}
		if err := tx.Delete(&domain.RealmUser{}, "realm_id = ?", realm.Id).Error; err != nil {
			return err
		}
		for _, u := range realm.Users {
			if err := tx.Create(&domain.RealmUser{RealmId: realm.Id, UserIdentifier: u}).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *SqlRepo) DeleteRealm(ctx context.Context, id string) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Delete(&domain.RealmUser{}, "realm_id = ?", id).Error; err != nil {
			return err
		}
		return tx.Delete(&domain.Realm{}, "id = ?", id).Error
	})
}

func (r *SqlRepo) GetRoutingSettings(ctx context.Context) (*domain.RoutingSettings, error) {
	var s domain.RoutingSettings
	err := r.db.WithContext(ctx).Where("id = ?", domain.RoutingSettingsId).
		Attrs(domain.RoutingSettings{Id: domain.RoutingSettingsId}).FirstOrInit(&s).Error
	if err != nil {
		return nil, err
	}
	return &s, nil
}

func (r *SqlRepo) SaveRoutingSettings(ctx context.Context, s *domain.RoutingSettings) error {
	s.Id = domain.RoutingSettingsId
	return r.db.WithContext(ctx).Save(s).Error
}

// GetClientState returns the client state of a peer, a zero state (with the id) if it has none.
func (r *SqlRepo) GetClientState(ctx context.Context, id domain.PeerIdentifier) (*domain.ClientState, error) {
	s := domain.ClientState{PeerIdentifier: id}
	err := r.db.WithContext(ctx).Where("peer_identifier = ?", id).Limit(1).Find(&s).Error
	return &s, err
}

// GetClientStates returns the client states of all peers.
func (r *SqlRepo) GetClientStates(ctx context.Context) ([]domain.ClientState, error) {
	var states []domain.ClientState
	err := r.db.WithContext(ctx).Order("peer_identifier").Find(&states).Error
	return states, err
}

// UpsertClientState inserts the state, or updates only the given columns of an existing one, so the client
// and the admin never overwrite each other's fields.
func (r *SqlRepo) UpsertClientState(ctx context.Context, s *domain.ClientState, columns ...string) error {
	return r.db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "peer_identifier"}},
		DoUpdates: clause.AssignmentColumns(columns),
	}).Create(s).Error
}

// RenameClientStatePeer moves the client state of a peer to its new identifier (public key rotation).
func (r *SqlRepo) RenameClientStatePeer(ctx context.Context, oldId, newId domain.PeerIdentifier) error {
	return r.db.WithContext(ctx).Model(&domain.ClientState{}).Where("peer_identifier = ?", oldId).
		Update("peer_identifier", newId).Error
}

// endregion routing

// GetPeerRequests returns the requests of a user (empty: of all users), the newest first.
func (r *SqlRepo) GetPeerRequests(ctx context.Context, user domain.UserIdentifier) ([]domain.PeerRequest, error) {
	var requests []domain.PeerRequest
	q := r.db.WithContext(ctx).Order("created_at desc, id")
	if user != "" {
		q = q.Where("user_identifier = ?", user)
	}
	err := q.Find(&requests).Error
	return requests, err
}

func (r *SqlRepo) GetPeerRequest(ctx context.Context, id string) (*domain.PeerRequest, error) {
	var request domain.PeerRequest
	err := r.db.WithContext(ctx).Where("id = ?", id).First(&request).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &request, nil
}

func (r *SqlRepo) CreatePeerRequest(ctx context.Context, request *domain.PeerRequest) error {
	return r.db.WithContext(ctx).Create(request).Error
}

// UpdatePeerRequest saves the request if its status in the database is still from, else it returns ErrNotFound.
func (r *SqlRepo) UpdatePeerRequest(ctx context.Context, request *domain.PeerRequest,
	from domain.PeerRequestStatus) error {
	res := r.db.WithContext(ctx).Model(&domain.PeerRequest{}).Select("*").
		Where("id = ? AND status = ?", request.Id, from).Updates(request)
	if res.Error == nil && res.RowsAffected == 0 {
		return domain.ErrNotFound
	}
	return res.Error
}
