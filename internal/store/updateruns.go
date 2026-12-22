package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Update run statuses. unknown is written by the server when no terminal
// phase arrives; the agent never sends it.
const (
	UpdatePending        = "pending"
	UpdatePulling        = "pulling"
	UpdateStarting       = "starting"
	UpdateHealthy        = "healthy"
	UpdateRollingBack    = "rolling_back"
	UpdateRolledBack     = "rolled_back"
	UpdateRollbackFailed = "rollback_failed"
	UpdateFailed         = "failed"
	UpdateRefused        = "refused"
	UpdateUnknown        = "unknown"

	UpdateTriggerUI     = "ui"
	UpdateTriggerAPI    = "api"
	UpdateTriggerPolicy = "policy"

	// MaxUpdateDetailBytes is the stored cap for an agent phase detail.
	MaxUpdateDetailBytes = 500

	// StaleUpdateAge is how long a non-terminal run may go without a newer
	// phase before the server marks it unknown.
	StaleUpdateAge = 30 * time.Minute
)

// ErrActiveUpdate is returned when this host already has a non-terminal run
// for the same Stack, or for the same container when it has no Stack.
var ErrActiveUpdate = errors.New("store: container already has a non-terminal update")

// nonTerminalUpdateStatuses match the partial unique index update_runs_one_active.
var nonTerminalUpdateStatuses = []string{
	UpdatePending, UpdatePulling, UpdateStarting, UpdateRollingBack,
}

// agentTerminalUpdateStatuses are phases the agent reports as final. A run
// the server marked unknown may still move to one of these.
var agentTerminalUpdateStatuses = []string{
	UpdateHealthy, UpdateRolledBack, UpdateRollbackFailed, UpdateFailed, UpdateRefused,
}

// UpdateRun is one recorded image update for a container.
type UpdateRun struct {
	ID          uuid.UUID
	OrgID       uuid.UUID
	HostID      uuid.UUID
	ContainerID string
	Project     string
	ImageRef    string
	FromDigest  string
	ToDigest    string
	Status      string
	Detail      string
	StartedBy   *uuid.UUID
	Trigger     string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// UpdateStatusTerminal reports whether status is a final phase. A final phase
// other than unknown is never moved. unknown is the server's own guess when
// no terminal event arrived, and a later agent terminal phase may replace it.
func UpdateStatusTerminal(status string) bool {
	switch status {
	case UpdateHealthy, UpdateRolledBack, UpdateRollbackFailed, UpdateFailed, UpdateRefused, UpdateUnknown:
		return true
	default:
		return false
	}
}

func validUpdateStatus(status string) bool {
	switch status {
	case UpdatePending, UpdatePulling, UpdateStarting, UpdateRollingBack,
		UpdateHealthy, UpdateRolledBack, UpdateRollbackFailed, UpdateFailed, UpdateRefused, UpdateUnknown:
		return true
	default:
		return false
	}
}

func validUpdateTrigger(trigger string) bool {
	switch trigger {
	case UpdateTriggerUI, UpdateTriggerAPI, UpdateTriggerPolicy:
		return true
	default:
		return false
	}
}

const updateRunCols = `id, org_id, host_id, container_id, COALESCE(project, ''), image_ref, from_digest, to_digest,
	status, detail, started_by, trigger, created_at, updated_at`

func scanUpdateRun(row pgx.Row) (UpdateRun, error) {
	var r UpdateRun
	err := row.Scan(
		&r.ID, &r.OrgID, &r.HostID, &r.ContainerID, &r.Project, &r.ImageRef, &r.FromDigest, &r.ToDigest,
		&r.Status, &r.Detail, &r.StartedBy, &r.Trigger, &r.CreatedAt, &r.UpdatedAt,
	)
	return r, err
}

func collectUpdateRuns(rows pgx.Rows) ([]UpdateRun, error) {
	defer rows.Close()
	var out []UpdateRun
	for rows.Next() {
		r, err := scanUpdateRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if out == nil {
		out = []UpdateRun{}
	}
	return out, rows.Err()
}

// clipUpdateDetail cuts s to MaxUpdateDetailBytes on a rune boundary and
// drops NULs, which PostgreSQL refuses in text.
func clipUpdateDetail(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	if len(s) <= MaxUpdateDetailBytes {
		return s
	}
	s = s[:MaxUpdateDetailBytes]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// CreateUpdateRun inserts a pending run. id is the idempotency key: when that
// id already exists in this organisation the existing row is returned and
// created is false. A different id while this host still has a non-terminal
// run for the same Stack (or the same container, when Project is empty)
// returns ErrActiveUpdate. The key matches update_runs_one_active.
func (s *Store) CreateUpdateRun(ctx context.Context, in UpdateRun) (UpdateRun, bool, error) {
	if in.OrgID == uuid.Nil || in.HostID == uuid.Nil || in.ContainerID == "" {
		return UpdateRun{}, false, fmt.Errorf("store: CreateUpdateRun: organisation, host and container are required")
	}
	if !validUpdateTrigger(in.Trigger) {
		return UpdateRun{}, false, fmt.Errorf("store: CreateUpdateRun: trigger %q", in.Trigger)
	}
	if in.ID == uuid.Nil {
		id, err := uuid.NewRandom()
		if err != nil {
			return UpdateRun{}, false, fmt.Errorf("store: CreateUpdateRun: %w", err)
		}
		in.ID = id
	}
	in.Detail = clipUpdateDetail(in.Detail)
	row, err := insertUpdateRun(ctx, s.pool, in)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			if pgErr.ConstraintName == "update_runs_one_active" {
				return UpdateRun{}, false, fmt.Errorf("store: CreateUpdateRun: %w", ErrActiveUpdate)
			}
			existing, gerr := s.GetUpdateRun(ctx, in.OrgID, in.ID)
			if gerr != nil {
				return UpdateRun{}, false, fmt.Errorf("store: CreateUpdateRun: %w", gerr)
			}
			return existing, false, nil
		}
		return UpdateRun{}, false, fmt.Errorf("store: CreateUpdateRun: %w", err)
	}
	return row, true, nil
}

// rowQuerier is the pool or a transaction.
type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func insertUpdateRun(ctx context.Context, q rowQuerier, in UpdateRun) (UpdateRun, error) {
	return scanUpdateRun(q.QueryRow(ctx, `
		INSERT INTO update_runs (
			id, org_id, host_id, container_id, project, image_ref, from_digest, to_digest,
			status, detail, started_by, trigger
		) VALUES ($1,$2,$3,$4,NULLIF($5, ''),$6,$7,$8,$9,$10,$11,$12)
		RETURNING `+updateRunCols,
		in.ID, in.OrgID, in.HostID, in.ContainerID, in.Project, in.ImageRef, in.FromDigest, in.ToDigest,
		UpdatePending, in.Detail, in.StartedBy, in.Trigger,
	))
}

// GetUpdateRun returns one run in the organisation, or ErrNotFound.
func (s *Store) GetUpdateRun(ctx context.Context, orgID, id uuid.UUID) (UpdateRun, error) {
	r, err := scanUpdateRun(s.pool.QueryRow(ctx, `
		SELECT `+updateRunCols+` FROM update_runs WHERE org_id = $1 AND id = $2`, orgID, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return UpdateRun{}, fmt.Errorf("store: GetUpdateRun: %w", ErrNotFound)
		}
		return UpdateRun{}, fmt.Errorf("store: GetUpdateRun: %w", err)
	}
	return r, nil
}

// ListUpdateRuns returns the newest runs of a host. limit defaults to 20 and
// is capped at 100.
func (s *Store) ListUpdateRuns(ctx context.Context, orgID, hostID uuid.UUID, limit int) ([]UpdateRun, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+updateRunCols+` FROM update_runs
		WHERE org_id = $1 AND host_id = $2
		ORDER BY created_at DESC, id DESC
		LIMIT $3`, orgID, hostID, limit)
	if err != nil {
		return nil, fmt.Errorf("store: ListUpdateRuns: %w", err)
	}
	out, err := collectUpdateRuns(rows)
	if err != nil {
		return nil, fmt.Errorf("store: ListUpdateRuns: %w", err)
	}
	return out, nil
}

// NonTerminalUpdateRun returns the in-progress run for this host and Stack,
// or ErrNotFound. project and containerID use the same key as
// update_runs_one_active: an empty project matches the container id.
func (s *Store) NonTerminalUpdateRun(ctx context.Context, orgID, hostID uuid.UUID, containerID, project string) (UpdateRun, error) {
	r, err := scanUpdateRun(s.pool.QueryRow(ctx, `
		SELECT `+updateRunCols+` FROM update_runs
		WHERE org_id = $1 AND host_id = $2
		  AND COALESCE(NULLIF(project, ''), container_id) = COALESCE(NULLIF($3, ''), $4)
		  AND status = ANY($5)
		ORDER BY created_at DESC
		LIMIT 1`, orgID, hostID, project, containerID, nonTerminalUpdateStatuses))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return UpdateRun{}, fmt.Errorf("store: NonTerminalUpdateRun: %w", ErrNotFound)
		}
		return UpdateRun{}, fmt.Errorf("store: NonTerminalUpdateRun: %w", err)
	}
	return r, nil
}

// ApplyUpdateEvent sets status and detail on a run of this organisation and
// host. applied is false when the row is left unchanged: a terminal status
// other than unknown never moves, and unknown moves only to an agent terminal
// phase (healthy, rolled_back, rollback_failed, failed, refused), not to a
// non-terminal one. ErrNotFound means the run is missing or belongs to another host.
func (s *Store) ApplyUpdateEvent(ctx context.Context, orgID, hostID, runID uuid.UUID, status, detail string) (UpdateRun, bool, error) {
	if !validUpdateStatus(status) {
		return UpdateRun{}, false, fmt.Errorf("store: ApplyUpdateEvent: status %q", status)
	}
	detail = clipUpdateDetail(detail)
	rows, err := s.pool.Query(ctx, `
		UPDATE update_runs SET status = $4, detail = $5, updated_at = now()
		WHERE id = $1 AND org_id = $2 AND host_id = $3
		  AND (
		    status = ANY($6)
		    OR (status = $7 AND $4 = ANY($8))
		  )
		RETURNING `+updateRunCols,
		runID, orgID, hostID, status, detail, nonTerminalUpdateStatuses, UpdateUnknown, agentTerminalUpdateStatuses)
	if err != nil {
		return UpdateRun{}, false, fmt.Errorf("store: ApplyUpdateEvent: %w", err)
	}
	updated, err := collectUpdateRuns(rows)
	if err != nil {
		return UpdateRun{}, false, fmt.Errorf("store: ApplyUpdateEvent: %w", err)
	}
	if len(updated) == 1 {
		return updated[0], true, nil
	}
	existing, err := scanUpdateRun(s.pool.QueryRow(ctx, `
		SELECT `+updateRunCols+` FROM update_runs
		WHERE id = $1 AND org_id = $2 AND host_id = $3`, runID, orgID, hostID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return UpdateRun{}, false, fmt.Errorf("store: ApplyUpdateEvent: %w", ErrNotFound)
		}
		return UpdateRun{}, false, fmt.Errorf("store: ApplyUpdateEvent: %w", err)
	}
	return existing, false, nil
}

// MarkStaleUpdateRuns sets non-terminal runs whose updated_at is older than
// olderThan before now to unknown. A nil organisation or host means every
// row the connection can see (the sweep). The returned rows are the ones
// this call changed. updated_at is the database clock, like every other write
// to it: the pause of an update policy compares it with resumed_at.
func (s *Store) MarkStaleUpdateRuns(ctx context.Context, orgID, hostID uuid.UUID, now time.Time, olderThan time.Duration) ([]UpdateRun, error) {
	if olderThan <= 0 {
		olderThan = StaleUpdateAge
	}
	cutoff := now.Add(-olderThan)
	rows, err := s.pool.Query(ctx, `
		UPDATE update_runs SET
			status = $1,
			detail = $2,
			updated_at = now()
		WHERE status = ANY($3)
		  AND updated_at < $4
		  AND ($5::uuid IS NULL OR org_id = $5)
		  AND ($6::uuid IS NULL OR host_id = $6)
		RETURNING `+updateRunCols,
		UpdateUnknown, "no terminal event",
		nonTerminalUpdateStatuses, cutoff.UTC(), uuidOrNull(orgID), uuidOrNull(hostID))
	if err != nil {
		return nil, fmt.Errorf("store: MarkStaleUpdateRuns: %w", err)
	}
	out, err := collectUpdateRuns(rows)
	if err != nil {
		return nil, fmt.Errorf("store: MarkStaleUpdateRuns: %w", err)
	}
	return out, nil
}

func uuidOrNull(id uuid.UUID) any {
	if id == uuid.Nil {
		return nil
	}
	return id
}
