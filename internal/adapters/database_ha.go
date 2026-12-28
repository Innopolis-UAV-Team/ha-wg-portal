package adapters

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-sql-driver/mysql"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/h44z/wg-portal/internal/domain"
)

// region ha

func (r *SqlRepo) GetHaState(ctx context.Context) (*domain.HaState, error) {
	var s domain.HaState
	err := r.db.WithContext(ctx).Where("id = ?", domain.HaStateId).
		Attrs(domain.HaState{Id: domain.HaStateId}).FirstOrInit(&s).Error
	if err != nil {
		return nil, err
	}
	return &s, nil
}

func (r *SqlRepo) SaveHaState(ctx context.Context, updateFunc func(s *domain.HaState) error) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var s domain.HaState
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ?", domain.HaStateId).
			Attrs(domain.HaState{Id: domain.HaStateId}).FirstOrInit(&s).Error
		if err != nil {
			return err
		}
		if err := updateFunc(&s); err != nil {
			return err
		}
		return tx.Save(&s).Error
	})
}

func (r *SqlRepo) GetHaNodes(ctx context.Context) ([]domain.HaNode, error) {
	var nodes []domain.HaNode
	err := r.db.WithContext(ctx).Order("node_id").Find(&nodes).Error
	return nodes, err
}

func (r *SqlRepo) GetHaNode(ctx context.Context, id string) (*domain.HaNode, error) {
	var n domain.HaNode
	err := r.db.WithContext(ctx).First(&n, "node_id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, domain.ErrNotFound
	}
	return &n, err
}

func (r *SqlRepo) SaveHaNode(ctx context.Context, node *domain.HaNode) error {
	return r.db.WithContext(ctx).Save(node).Error
}

// RegisterHaNode inserts the node, or on a re-registration updates only its PublicIp and RegisteredAt, keeping
// the admin's settings, the mesh index and key, the heartbeat and the probe state.
func (r *SqlRepo) RegisterHaNode(ctx context.Context, node *domain.HaNode) error {
	return r.db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "node_id"}},
		DoUpdates: clause.AssignmentColumns([]string{"public_ip", "registered_at"}),
	}).Create(node).Error
}

// TouchHaNodeHeartbeat only updates the heartbeat, version and mesh key columns, so it never overwrites probe
// results written concurrently by the orchestrator on another Galera member. meshHandshakes nil = not known.
func (r *SqlRepo) TouchHaNodeHeartbeat(ctx context.Context, id string, at time.Time, version, meshPublicKey string,
	meshHandshakes map[int]time.Time,
) error {
	columns := map[string]any{"last_heartbeat": at, "version": version, "mesh_public_key": meshPublicKey,
		"realms_enforced_at": at}
	if meshHandshakes != nil {
		handshakes, err := json.Marshal(meshHandshakes) // a map update does not go through the column's serializer
		if err != nil {
			return err
		}
		columns["mesh_handshakes"], columns["mesh_reported_at"] = string(handshakes), at
	}
	return retryDeadlock(func() error {
		res := r.db.WithContext(ctx).Model(&domain.HaNode{}).Where("node_id = ?", id).Updates(columns)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return domain.ErrNotFound
		}
		return nil
	})
}

// AllocateHaNodeMeshIndex gives the node the lowest free mesh index if it has none yet. The unique index makes
// a parallel allocation of the same index fail, which is retried with fresh data.
func (r *SqlRepo) AllocateHaNodeMeshIndex(ctx context.Context, id string) (int, error) {
	var err error
	for range 5 {
		var nodes []domain.HaNode
		if err = r.db.WithContext(ctx).Find(&nodes).Error; err != nil {
			continue
		}
		used := map[int]bool{}
		for _, n := range nodes {
			if n.NodeId == id && n.MeshIndex != nil {
				return *n.MeshIndex, nil
			}
			if n.MeshIndex != nil {
				used[*n.MeshIndex] = true
			}
		}
		idx := domain.LowestFree(used, domain.MaxExitSlot)
		if idx == 0 {
			return 0, fmt.Errorf("%w: all %d mesh indexes are in use", domain.ErrInvalidData, domain.MaxExitSlot)
		}
		res := r.db.WithContext(ctx).Model(&domain.HaNode{}).Where("node_id = ? AND mesh_index IS NULL", id).
			Update("mesh_index", idx)
		if err = res.Error; err == nil && res.RowsAffected == 0 {
			return 0, domain.ErrNotFound
		}
		if err == nil {
			return idx, nil
		}
	}
	return 0, fmt.Errorf("allocate mesh index of %s: %w", id, err)
}

func (r *SqlRepo) UpdateHaNodeProbe(ctx context.Context, id string, ok bool, result string, at time.Time) error {
	fails := gorm.Expr("consecutive_fails + 1")
	if ok {
		fails = gorm.Expr("0")
	}
	return retryDeadlock(func() error {
		return r.db.WithContext(ctx).Model(&domain.HaNode{}).Where("node_id = ?", id).Updates(map[string]any{
			"last_probe_at":     at,
			"last_probe_ok":     ok,
			"last_probe_result": result,
			"consecutive_fails": fails,
		}).Error
	})
}

// UpdateHaNodeSettings only updates the admin's columns, so heartbeats and probe results are never overwritten.
func (r *SqlRepo) UpdateHaNodeSettings(ctx context.Context, id, endpoint, tlsHost string, extraIps []string,
	draining bool,
) error {
	// a struct, not a map: only that goes through the serializer of ExtraIps
	return r.db.WithContext(ctx).Model(&domain.HaNode{}).Where("node_id = ?", id).
		Select("endpoint", "tls_host", "extra_ips", "draining").
		Updates(&domain.HaNode{Endpoint: endpoint, TlsHost: tlsHost, ExtraIps: extraIps, Draining: draining}).Error
}

func (r *SqlRepo) DeleteHaNode(ctx context.Context, id string) error {
	return r.db.WithContext(ctx).Delete(&domain.HaNode{}, "node_id = ?", id).Error
}

func (r *SqlRepo) GetHaJoinTokens(ctx context.Context) ([]domain.HaJoinToken, error) {
	var tokens []domain.HaJoinToken
	err := r.db.WithContext(ctx).Order("created_at desc").Find(&tokens).Error
	return tokens, err
}

func (r *SqlRepo) SaveHaJoinToken(ctx context.Context, token *domain.HaJoinToken) error {
	return r.db.WithContext(ctx).Save(token).Error
}

func (r *SqlRepo) DeleteHaJoinToken(ctx context.Context, id string) error {
	return r.db.WithContext(ctx).Delete(&domain.HaJoinToken{}, "id = ?", id).Error
}

// ConsumeHaJoinToken atomically decrements the uses of a valid token. It returns domain.ErrNotFound for
// unknown, expired or used up tokens.
func (r *SqlRepo) ConsumeHaJoinToken(ctx context.Context, tokenHash string, now time.Time) error {
	res := r.db.WithContext(ctx).Model(&domain.HaJoinToken{}).
		Where("token_hash = ? AND expires_at > ? AND uses_left > 0", tokenHash, now).
		Update("uses_left", gorm.Expr("uses_left - 1"))
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// GetHaProbePeers returns the coordinator's probe peers and, without an interface, those of our own hosts: neither is a
// client that is located on a jumper.
func (r *SqlRepo) GetHaProbePeers(ctx context.Context) ([]domain.HaProbePeer, error) {
	var probes []domain.HaProbePeer
	if err := r.db.WithContext(ctx).Find(&probes).Error; err != nil {
		return nil, err
	}
	states, err := r.GetClientStates(ctx) // filtered here: a node may be newer than the coordinator's schema
	for _, s := range states {
		if s.ProbePeer != "" {
			probes = append(probes, domain.HaProbePeer{PeerIdentifier: s.ProbePeer})
		}
	}
	return probes, err
}

func (r *SqlRepo) SaveHaProbePeer(ctx context.Context, probe *domain.HaProbePeer) error {
	return r.db.WithContext(ctx).Save(probe).Error
}

// ReplaceHaPeerSessions replaces all sessions of the node in one transaction.
func (r *SqlRepo) ReplaceHaPeerSessions(ctx context.Context, nodeId string, sessions []domain.HaPeerSession) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Delete(&domain.HaPeerSession{}, "node_id = ?", nodeId).Error; err != nil {
			return err
		}
		if len(sessions) == 0 {
			return nil
		}
		return tx.Create(&sessions).Error
	})
}

// SyncHaPeerSessions upserts the given sessions of the node and deletes its other rows, in one transaction.
func (r *SqlRepo) SyncHaPeerSessions(ctx context.Context, nodeId string, sessions []domain.HaPeerSession) error {
	return retryDeadlock(func() error {
		return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if len(sessions) == 0 {
				return tx.Delete(&domain.HaPeerSession{}, "node_id = ?", nodeId).Error
			}
			if err := tx.Clauses(clause.OnConflict{UpdateAll: true}).Create(&sessions).Error; err != nil {
				return err
			}
			ids := make([]domain.PeerIdentifier, len(sessions))
			for i, s := range sessions {
				ids[i] = s.PeerIdentifier
			}
			return tx.Delete(&domain.HaPeerSession{}, "node_id = ? AND peer_identifier NOT IN ?", nodeId, ids).Error
		})
	})
}

// GetHaPeerSessions returns the sessions of one node, or of all nodes for an empty nodeId.
func (r *SqlRepo) GetHaPeerSessions(ctx context.Context, nodeId string) ([]domain.HaPeerSession, error) {
	var sessions []domain.HaPeerSession
	q := r.db.WithContext(ctx)
	if nodeId != "" {
		q = q.Where("node_id = ?", nodeId)
	}
	err := q.Find(&sessions).Error
	return sessions, err
}

// retryDeadlock repeats a write that lost against a write to the same rows on another Galera member, which MariaDB
// reports as a deadlock after it rolled the losing transaction back.
func retryDeadlock(write func() error) error {
	var err error
	for range 3 {
		err = write()
		var dbErr *mysql.MySQLError
		if !errors.As(err, &dbErr) || dbErr.Number != 1213 {
			return err
		}
		time.Sleep(50 * time.Millisecond) // an immediate repeat often meets the same write again
	}
	return err
}

// endregion ha
