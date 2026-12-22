package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	UpdatePolicyManual = "manual"
	UpdatePolicyAuto   = "auto"
)

// pauseRunStatuses are policy-run outcomes that pause automatic updates.
// refused changed nothing on the host and does not pause.
var pauseRunStatuses = []string{
	UpdateRolledBack, UpdateRollbackFailed, UpdateFailed, UpdateUnknown,
}

// blockedRunStatuses are terminal outcomes that keep a policy from retrying
// the same digest on the same stack.
var blockedRunStatuses = []string{
	UpdateRefused, UpdateRolledBack, UpdateRollbackFailed, UpdateFailed, UpdateUnknown,
}

// UpdatePolicy is the stored or default policy of one stack on one host.
// Paused is derived from update_runs, never stored.
type UpdatePolicy struct {
	OrgID          uuid.UUID
	HostID         uuid.UUID
	HostName       string
	Stack          string
	Mode           string
	Window         string
	PatchOnly      bool
	ResumedAt      time.Time
	UpdatedBy      *uuid.UUID
	UpdatedAt      time.Time
	Paused         bool
	PausedRunID    uuid.UUID
	PausedStatus   string
	PausedDetail   string
	PausedImageRef string
	PausedAt       time.Time
}

// pausedRunSQL joins the newest policy run that pauses this stack: same org,
// host and project, trigger policy, a pausing status, and updated_at after
// resumed_at. Shared by get, list and the alert query.
//
// update_runs.updated_at moves only when a status is applied
// (ApplyUpdateEvent and MarkStaleUpdateRuns). Create sets it once; a write
// that does not apply a status leaves it.
const pausedRunSQL = `
	LEFT JOIN LATERAL (
		SELECT r.id, r.status, r.detail, r.image_ref, r.updated_at
		FROM update_runs r
		WHERE r.org_id = p.org_id
		  AND r.host_id = p.host_id
		  AND r.project = p.stack
		  AND r.trigger = 'policy'
		  AND r.status = ANY($pause)
		  AND r.updated_at > p.resumed_at
		ORDER BY r.updated_at DESC, r.id DESC
		LIMIT 1
	) pause ON p.mode = 'auto'`

const policyCols = `p.org_id, p.host_id, p.stack, p.mode, p.update_window, p.patch_only,
	p.resumed_at, p.updated_by, p.updated_at,
	pause.id, pause.status, pause.detail, pause.image_ref, pause.updated_at`

type policyScanner interface {
	Scan(dest ...any) error
}

func defaultUpdatePolicy(orgID, hostID uuid.UUID, stack string) UpdatePolicy {
	return UpdatePolicy{
		OrgID: orgID, HostID: hostID, Stack: stack,
		Mode: UpdatePolicyManual, PatchOnly: true,
	}
}

func pausedJoin(param string) string {
	return strings.Replace(pausedRunSQL, "$pause", param, 1)
}

func scanUpdatePolicy(row policyScanner) (UpdatePolicy, error) {
	var (
		p        UpdatePolicy
		runID    *uuid.UUID
		status   *string
		detail   *string
		imageRef *string
		pausedAt *time.Time
	)
	err := row.Scan(
		&p.OrgID, &p.HostID, &p.Stack, &p.Mode, &p.Window, &p.PatchOnly,
		&p.ResumedAt, &p.UpdatedBy, &p.UpdatedAt,
		&runID, &status, &detail, &imageRef, &pausedAt,
	)
	if err != nil {
		return UpdatePolicy{}, err
	}
	applyPause(&p, runID, status, detail, imageRef, pausedAt)
	return p, nil
}

func applyPause(p *UpdatePolicy, runID *uuid.UUID, status, detail, imageRef *string, pausedAt *time.Time) {
	if p.Mode != UpdatePolicyAuto || runID == nil {
		return
	}
	p.Paused = true
	p.PausedRunID = *runID
	if status != nil {
		p.PausedStatus = *status
	}
	if detail != nil {
		p.PausedDetail = *detail
	}
	if imageRef != nil {
		p.PausedImageRef = *imageRef
	}
	if pausedAt != nil {
		p.PausedAt = *pausedAt
	}
}

// GetUpdatePolicy returns the stored policy, or the default (manual,
// patch_only true, not paused) when no row exists.
func (s *Store) GetUpdatePolicy(ctx context.Context, orgID, hostID uuid.UUID, stack string) (UpdatePolicy, error) {
	p, err := scanUpdatePolicy(s.pool.QueryRow(ctx, `
		SELECT `+policyCols+`
		FROM update_policies p
		`+pausedJoin("$4")+`
		WHERE p.org_id = $1 AND p.host_id = $2 AND p.stack = $3`,
		orgID, hostID, stack, pauseRunStatuses))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return defaultUpdatePolicy(orgID, hostID, stack), nil
		}
		return UpdatePolicy{}, fmt.Errorf("store: GetUpdatePolicy: %w", err)
	}
	return p, nil
}

// ListUpdatePolicies returns the stored policies of a host. A stack with no
// row is omitted.
func (s *Store) ListUpdatePolicies(ctx context.Context, orgID, hostID uuid.UUID) ([]UpdatePolicy, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+policyCols+`
		FROM update_policies p
		`+pausedJoin("$3")+`
		WHERE p.org_id = $1 AND p.host_id = $2
		ORDER BY p.stack`,
		orgID, hostID, pauseRunStatuses)
	if err != nil {
		return nil, fmt.Errorf("store: ListUpdatePolicies: %w", err)
	}
	defer rows.Close()
	var out []UpdatePolicy
	for rows.Next() {
		p, err := scanUpdatePolicy(rows)
		if err != nil {
			return nil, fmt.Errorf("store: ListUpdatePolicies: %w", err)
		}
		out = append(out, p)
	}
	if out == nil {
		out = []UpdatePolicy{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: ListUpdatePolicies: %w", err)
	}
	return out, nil
}

// ListPausedUpdatePolicies returns paused auto policies of the organisation,
// joined with the host name. Revoked hosts are omitted.
func (s *Store) ListPausedUpdatePolicies(ctx context.Context, orgID uuid.UUID) ([]UpdatePolicy, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+policyCols+`, h.name
		FROM update_policies p
		JOIN hosts h ON h.id = p.host_id AND h.org_id = p.org_id AND h.revoked_at IS NULL
		`+pausedJoin("$2")+`
		WHERE p.org_id = $1 AND p.mode = 'auto' AND pause.id IS NOT NULL
		ORDER BY h.name, p.stack`,
		orgID, pauseRunStatuses)
	if err != nil {
		return nil, fmt.Errorf("store: ListPausedUpdatePolicies: %w", err)
	}
	defer rows.Close()
	var out []UpdatePolicy
	for rows.Next() {
		var (
			p        UpdatePolicy
			runID    *uuid.UUID
			status   *string
			detail   *string
			imageRef *string
			pausedAt *time.Time
		)
		if err := rows.Scan(
			&p.OrgID, &p.HostID, &p.Stack, &p.Mode, &p.Window, &p.PatchOnly,
			&p.ResumedAt, &p.UpdatedBy, &p.UpdatedAt,
			&runID, &status, &detail, &imageRef, &pausedAt,
			&p.HostName,
		); err != nil {
			return nil, fmt.Errorf("store: ListPausedUpdatePolicies: %w", err)
		}
		applyPause(&p, runID, status, detail, imageRef, pausedAt)
		out = append(out, p)
	}
	if out == nil {
		out = []UpdatePolicy{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: ListPausedUpdatePolicies: %w", err)
	}
	return out, nil
}

// PutUpdatePolicy inserts or replaces the policy of one stack. resumed_at
// becomes now when the mode changes to auto from anything else, or when
// resume is true. Otherwise resumed_at stays as it was.
func (s *Store) PutUpdatePolicy(ctx context.Context, in UpdatePolicy, resume bool) (UpdatePolicy, error) {
	if in.OrgID == uuid.Nil || in.HostID == uuid.Nil || in.Stack == "" {
		return UpdatePolicy{}, fmt.Errorf("store: PutUpdatePolicy: organisation, host and stack are required")
	}
	if in.Mode != UpdatePolicyManual && in.Mode != UpdatePolicyAuto {
		return UpdatePolicy{}, fmt.Errorf("store: PutUpdatePolicy: mode %q", in.Mode)
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO update_policies (
			org_id, host_id, stack, mode, update_window, patch_only, resumed_at, updated_by, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,now(),$7,now())
		ON CONFLICT (host_id, stack) DO UPDATE SET
			mode = EXCLUDED.mode,
			update_window = EXCLUDED.update_window,
			patch_only = EXCLUDED.patch_only,
			updated_by = EXCLUDED.updated_by,
			updated_at = now(),
			resumed_at = CASE
				WHEN $8 OR (EXCLUDED.mode = 'auto' AND update_policies.mode IS DISTINCT FROM 'auto')
				THEN now()
				ELSE update_policies.resumed_at
			END
		WHERE update_policies.org_id = EXCLUDED.org_id`,
		in.OrgID, in.HostID, in.Stack, in.Mode, in.Window, in.PatchOnly, in.UpdatedBy, resume)
	if err != nil {
		return UpdatePolicy{}, fmt.Errorf("store: PutUpdatePolicy: %w", err)
	}
	return s.GetUpdatePolicy(ctx, in.OrgID, in.HostID, in.Stack)
}

// UpdateBlocked reports whether rule 6 forbids a policy run: a run for the
// same host, stack and digest already ended refused, rolled_back,
// rollback_failed, failed or unknown; any run exists for the same container
// and digest; or the stack already has an active run.
func (s *Store) UpdateBlocked(ctx context.Context, orgID, hostID uuid.UUID, stack, containerID, toDigest string) (bool, error) {
	var blocked bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM update_runs
			WHERE org_id = $1 AND host_id = $2 AND project = $3 AND to_digest = $4
			  AND status = ANY($5)
		) OR EXISTS (
			SELECT 1 FROM update_runs
			WHERE org_id = $1 AND host_id = $2 AND container_id = $6 AND to_digest = $4
		) OR EXISTS (
			SELECT 1 FROM update_runs
			WHERE org_id = $1 AND host_id = $2
			  AND COALESCE(NULLIF(project, ''), container_id) = COALESCE(NULLIF($3, ''), $6)
			  AND status = ANY($7)
		)`,
		orgID, hostID, stack, toDigest, blockedRunStatuses, containerID, nonTerminalUpdateStatuses,
	).Scan(&blocked)
	if err != nil {
		return false, fmt.Errorf("store: UpdateBlocked: %w", err)
	}
	return blocked, nil
}

// CountPolicyUpdates returns healthy runs started by a policy at or after since.
func (s *Store) CountPolicyUpdates(ctx context.Context, orgID uuid.UUID, since time.Time) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM update_runs
		WHERE org_id = $1 AND trigger = 'policy' AND status = $2 AND updated_at >= $3`,
		orgID, UpdateHealthy, since.UTC(),
	).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("store: CountPolicyUpdates: %w", err)
	}
	return n, nil
}
