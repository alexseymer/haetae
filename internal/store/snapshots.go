package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/alexseymer/haetae/internal/changes"
)

// HostRef names one active Host and its organisation.
type HostRef struct {
	OrgID uuid.UUID
	ID    uuid.UUID
}

// ListAllHosts returns every active (not revoked) Host of every organisation,
// for background loops. Owner pool only.
func (s *Store) ListAllHosts(ctx context.Context) ([]HostRef, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT org_id, id FROM hosts
		WHERE revoked_at IS NULL
		ORDER BY org_id, name, id`)
	if err != nil {
		return nil, fmt.Errorf("store: ListAllHosts: %w", err)
	}
	defer rows.Close()
	var out []HostRef
	for rows.Next() {
		var h HostRef
		if err := rows.Scan(&h.OrgID, &h.ID); err != nil {
			return nil, fmt.Errorf("store: ListAllHosts: %w", err)
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: ListAllHosts: %w", err)
	}
	return out, nil
}

// BuildHostSnapshot reads a Host's current state from the server's own tables
// and returns it as a change-report snapshot. Removed containers are left out.
func (s *Store) BuildHostSnapshot(ctx context.Context, orgID, hostID uuid.UUID, now time.Time) (changes.Snapshot, error) {
	snap := changes.Snapshot{
		Version:     1,
		TakenAt:     now,
		DiskUsedPct: -1,
		Containers:  []changes.Container{},
		Findings:    []string{},
	}

	rows, err := s.pool.Query(ctx, `
		SELECT c.name, c.stack, c.image, c.state, c.ports,
			COALESCE((
				SELECT sc.image_id FROM scans sc
				WHERE sc.org_id = c.org_id AND sc.host_id = c.host_id AND sc.container_id = c.container_id
				ORDER BY sc.created_at DESC LIMIT 1
			), ''),
			EXISTS (
				SELECT 1 FROM misconfigs m
				WHERE m.org_id = c.org_id AND m.host_id = c.host_id AND m.container_id = c.container_id
				  AND m.kind = 'privileged' AND m.resolved_at IS NULL
			),
			EXISTS (
				SELECT 1 FROM misconfigs m
				WHERE m.org_id = c.org_id AND m.host_id = c.host_id AND m.container_id = c.container_id
				  AND m.kind = 'docker_socket' AND m.resolved_at IS NULL
			),
			COALESCE((
				SELECT iu.drift FROM image_updates iu
				WHERE iu.org_id = c.org_id AND iu.host_id = c.host_id AND iu.container_id = c.container_id
			), '')
		FROM containers c
		WHERE c.org_id = $1 AND c.host_id = $2 AND c.removed_at IS NULL`,
		orgID, hostID,
	)
	if err != nil {
		return changes.Snapshot{}, fmt.Errorf("store: BuildHostSnapshot containers: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var c changes.Container
		var ports []byte
		if err := rows.Scan(&c.Name, &c.Stack, &c.Image, &c.State, &ports, &c.ImageID, &c.Privileged, &c.DockerSocket, &c.Drift); err != nil {
			return changes.Snapshot{}, fmt.Errorf("store: BuildHostSnapshot containers: %w", err)
		}
		var ps []Port
		if err := json.Unmarshal(ports, &ps); err != nil {
			return changes.Snapshot{}, fmt.Errorf("store: BuildHostSnapshot ports: %w", err)
		}
		c.Ports = []changes.Port{}
		for _, p := range ps {
			if p.Public == 0 {
				continue // exposed but not published on the Host
			}
			c.Ports = append(c.Ports, changes.Port{HostIP: p.IP, HostPort: int(p.Public), Proto: p.Proto})
		}
		snap.Containers = append(snap.Containers, c)
	}
	if err := rows.Err(); err != nil {
		return changes.Snapshot{}, fmt.Errorf("store: BuildHostSnapshot containers: %w", err)
	}
	sort.SliceStable(snap.Containers, func(i, j int) bool { return snap.Containers[i].Name < snap.Containers[j].Name })

	var used, total int64
	err = s.pool.QueryRow(ctx, `
		SELECT disk_used, disk_total FROM host_metrics
		WHERE org_id = $1 AND host_id = $2
		ORDER BY ts DESC LIMIT 1`, orgID, hostID,
	).Scan(&used, &total)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return changes.Snapshot{}, fmt.Errorf("store: BuildHostSnapshot disk: %w", err)
	case total > 0:
		snap.DiskUsedPct = float64(used) / float64(total) * 100
	}

	frows, err := s.pool.Query(ctx, `
		WITH latest_ok AS (
			SELECT DISTINCT ON (container_id) container_id, image_id
			FROM scans
			WHERE org_id = $1 AND host_id = $2 AND status = $3 AND image_id <> '' AND container_id <> ''
			ORDER BY container_id, COALESCE(finished_at, created_at) DESC
		)
		SELECT DISTINCT f.vuln_id, f.image_id
		FROM containers c
		JOIN latest_ok lo ON lo.container_id = c.container_id
		JOIN image_findings f ON f.org_id = $1 AND f.image_id = lo.image_id
		WHERE c.org_id = $1 AND c.host_id = $2 AND c.removed_at IS NULL
		  AND f.severity IN ('high', 'critical')`,
		orgID, hostID, ScanOK,
	)
	if err != nil {
		return changes.Snapshot{}, fmt.Errorf("store: BuildHostSnapshot findings: %w", err)
	}
	defer frows.Close()
	for frows.Next() {
		var vulnID, imageID string
		if err := frows.Scan(&vulnID, &imageID); err != nil {
			return changes.Snapshot{}, fmt.Errorf("store: BuildHostSnapshot findings: %w", err)
		}
		snap.Findings = append(snap.Findings, vulnID+"|"+imageID)
	}
	if err := frows.Err(); err != nil {
		return changes.Snapshot{}, fmt.Errorf("store: BuildHostSnapshot findings: %w", err)
	}
	sort.Strings(snap.Findings)
	return snap, nil
}

// SaveHostSnapshot stores a snapshot of one Host, keyed by its TakenAt.
func (s *Store) SaveHostSnapshot(ctx context.Context, orgID, hostID uuid.UUID, snap changes.Snapshot) error {
	data, err := json.Marshal(snap)
	if err != nil {
		return fmt.Errorf("store: SaveHostSnapshot: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO host_snapshots (org_id, host_id, taken_at, data)
		VALUES ($1, $2, $3, $4)`,
		orgID, hostID, snap.TakenAt, data,
	); err != nil {
		return fmt.Errorf("store: SaveHostSnapshot: %w", err)
	}
	return nil
}

// HostSnapshotBefore returns the newest snapshot of a Host taken at or before
// t. The bool is false when there is none.
func (s *Store) HostSnapshotBefore(ctx context.Context, orgID, hostID uuid.UUID, t time.Time) (changes.Snapshot, bool, error) {
	var data []byte
	err := s.pool.QueryRow(ctx, `
		SELECT data FROM host_snapshots
		WHERE org_id = $1 AND host_id = $2 AND taken_at <= $3
		ORDER BY taken_at DESC LIMIT 1`,
		orgID, hostID, t,
	).Scan(&data)
	if errors.Is(err, pgx.ErrNoRows) {
		return changes.Snapshot{}, false, nil
	}
	if err != nil {
		return changes.Snapshot{}, false, fmt.Errorf("store: HostSnapshotBefore: %w", err)
	}
	var snap changes.Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return changes.Snapshot{}, false, fmt.Errorf("store: HostSnapshotBefore: %w", err)
	}
	return snap, true, nil
}

// LatestHostSnapshotAt returns when the newest snapshot of a Host was taken.
// The bool is false when the Host has none.
func (s *Store) LatestHostSnapshotAt(ctx context.Context, orgID, hostID uuid.UUID) (time.Time, bool, error) {
	var at time.Time
	err := s.pool.QueryRow(ctx, `
		SELECT taken_at FROM host_snapshots
		WHERE org_id = $1 AND host_id = $2
		ORDER BY taken_at DESC LIMIT 1`,
		orgID, hostID,
	).Scan(&at)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, fmt.Errorf("store: LatestHostSnapshotAt: %w", err)
	}
	return at, true, nil
}

// PruneHostSnapshots deletes the snapshots of every organisation taken before
// olderThan and returns how many rows it removed. Owner pool only.
func (s *Store) PruneHostSnapshots(ctx context.Context, olderThan time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM host_snapshots WHERE taken_at < $1`, olderThan)
	if err != nil {
		return 0, fmt.Errorf("store: PruneHostSnapshots: %w", err)
	}
	return tag.RowsAffected(), nil
}

// DeployWindows returns the Haetae deploys of a Host that started in
// (from, to]. Stack is the project name, which the agent uses as the Compose
// project name.
func (s *Store) DeployWindows(ctx context.Context, orgID, hostID uuid.UUID, from, to time.Time) ([]changes.DeployWindow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT p.name, d.started_at, COALESCE(d.finished_at, d.started_at)
		FROM deploys d
		JOIN projects p ON p.id = d.project_id
		WHERE d.org_id = $1 AND d.host_id = $2
		  AND d.started_at > $3 AND d.started_at <= $4
		ORDER BY d.started_at`,
		orgID, hostID, from, to,
	)
	if err != nil {
		return nil, fmt.Errorf("store: DeployWindows: %w", err)
	}
	defer rows.Close()
	out := []changes.DeployWindow{}
	for rows.Next() {
		var w changes.DeployWindow
		if err := rows.Scan(&w.Stack, &w.From, &w.To); err != nil {
			return nil, fmt.Errorf("store: DeployWindows: %w", err)
		}
		out = append(out, w)
	}
	return out, rows.Err()
}
