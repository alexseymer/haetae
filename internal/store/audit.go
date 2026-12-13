package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AuditLog is one append-only audit_log row.
type AuditLog struct {
	ID         uuid.UUID
	OrgID      uuid.UUID
	At         time.Time
	ActorKind  string
	ActorID    *uuid.UUID
	Trigger    string
	ActionKind string
	Target     string
	Result     string
	Detail     json.RawMessage
}

// AuditFilter selects rows for ListAuditLogs. Zero values mean no filter.
// Before is a pagination cursor: only rows with (at, id) strictly older than
// (Before, BeforeID) are returned when Before is set.
type AuditFilter struct {
	ActionKind string
	ActorKind  string
	ActorID    *uuid.UUID
	From       time.Time
	To         time.Time
	Before     time.Time
	BeforeID   uuid.UUID
	Limit      int
}

const auditLogCols = `id, org_id, at, actor_kind, actor_id, trigger, action_kind, target, result, detail`

func scanAuditLog(row pgx.Row) (AuditLog, error) {
	var e AuditLog
	var detail []byte
	err := row.Scan(&e.ID, &e.OrgID, &e.At, &e.ActorKind, &e.ActorID, &e.Trigger,
		&e.ActionKind, &e.Target, &e.Result, &detail)
	if err != nil {
		return AuditLog{}, err
	}
	if len(detail) == 0 {
		detail = []byte("{}")
	}
	e.Detail = detail
	return e, nil
}

// TruncateAuditLogForTest clears audit_log for tests. It sets
// haetae.allow_audit_reset for the transaction only; production code must
// never call this. Without that setting, even the table owner cannot TRUNCATE.
func (s *Store) TruncateAuditLogForTest(ctx context.Context) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: TruncateAuditLogForTest: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('haetae.allow_audit_reset', 'on', true)`); err != nil {
		return fmt.Errorf("store: TruncateAuditLogForTest: set bypass: %w", err)
	}
	if _, err := tx.Exec(ctx, `TRUNCATE audit_log`); err != nil {
		return fmt.Errorf("store: TruncateAuditLogForTest: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: TruncateAuditLogForTest: commit: %w", err)
	}
	return nil
}

// InsertAuditLog appends one row. The application role has INSERT only; this
// path is also used by the server role from service hooks.
func (s *Store) InsertAuditLog(ctx context.Context, e AuditLog) (AuditLog, error) {
	if e.OrgID == uuid.Nil {
		return AuditLog{}, fmt.Errorf("store: InsertAuditLog: organisation required")
	}
	if e.At.IsZero() {
		return AuditLog{}, fmt.Errorf("store: InsertAuditLog: at required")
	}
	if len(e.Detail) == 0 {
		e.Detail = json.RawMessage("{}")
	}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO audit_log (org_id, at, actor_kind, actor_id, trigger, action_kind, target, result, detail)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		RETURNING id`,
		e.OrgID, e.At, e.ActorKind, e.ActorID, e.Trigger, e.ActionKind, e.Target, e.Result, []byte(e.Detail),
	).Scan(&e.ID)
	if err != nil {
		return AuditLog{}, fmt.Errorf("store: InsertAuditLog: %w", err)
	}
	return e, nil
}

// ListAuditLogs returns matching rows newest first.
func (s *Store) ListAuditLogs(ctx context.Context, orgID uuid.UUID, f AuditFilter) ([]AuditLog, error) {
	if orgID == uuid.Nil {
		return nil, fmt.Errorf("store: ListAuditLogs: organisation required")
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}

	q := `SELECT ` + auditLogCols + ` FROM audit_log WHERE org_id = $1`
	args := []any{orgID}
	n := 2
	add := func(cond string, v any) {
		q += fmt.Sprintf(cond, n)
		args = append(args, v)
		n++
	}
	if f.ActionKind != "" {
		add(" AND action_kind = $%d", f.ActionKind)
	}
	if f.ActorKind != "" {
		add(" AND actor_kind = $%d", f.ActorKind)
	}
	if f.ActorID != nil {
		add(" AND actor_id = $%d", *f.ActorID)
	}
	if !f.From.IsZero() {
		add(" AND at >= $%d", f.From.UTC())
	}
	if !f.To.IsZero() {
		add(" AND at <= $%d", f.To.UTC())
	}
	if !f.Before.IsZero() {
		q += fmt.Sprintf(" AND (at, id) < ($%d::timestamptz, $%d::uuid)", n, n+1)
		args = append(args, f.Before.UTC(), f.BeforeID)
		n += 2
	}
	q += fmt.Sprintf(" ORDER BY at DESC, id DESC LIMIT $%d", n)
	args = append(args, limit)

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: ListAuditLogs: %w", err)
	}
	defer rows.Close()

	var out []AuditLog
	for rows.Next() {
		e, err := scanAuditLog(rows)
		if err != nil {
			return nil, fmt.Errorf("store: ListAuditLogs: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
