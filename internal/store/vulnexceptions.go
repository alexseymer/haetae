package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// VulnException is an accepted risk (#65): a vulnerability the organisation
// has decided to live with, for one image or Host (nil means any), with a
// reason, an owner and an expiry. Records are revoked, never deleted.
type VulnException struct {
	ID        uuid.UUID
	OrgID     uuid.UUID
	VulnID    string
	ImageID   *string
	HostID    *uuid.UUID
	Reason    string
	CreatedBy uuid.UUID
	CreatedAt time.Time
	ExpiresAt time.Time
	RevokedAt *time.Time
}

// ExceptionSet holds the active accepted risks of one organisation (not
// revoked, not expired) for matching findings.
type ExceptionSet struct {
	list []VulnException
}

// Covers reports the first accepted risk that covers a finding: the vulnerability
// ids match (case-insensitive) and each of image and Host is either unset on
// the record or equal to the finding's.
func (s ExceptionSet) Covers(vulnID, imageID string, hostID uuid.UUID) (uuid.UUID, bool) {
	for _, e := range s.list {
		if e.Matches(vulnID, imageID, hostID) {
			return e.ID, true
		}
	}
	return uuid.Nil, false
}

// Matches reports whether the accepted risk names the vulnerability (case-insensitive)
// and covers the finding's image and Host, each of which is unset on the record or equal.
func (e VulnException) Matches(vulnID, imageID string, hostID uuid.UUID) bool {
	if !strings.EqualFold(e.VulnID, vulnID) {
		return false
	}
	if e.ImageID != nil && *e.ImageID != imageID {
		return false
	}
	if e.HostID != nil && *e.HostID != hostID {
		return false
	}
	return true
}

// StopsCoveringAt is when the accepted risk stopped covering: its revocation or
// its expiry, whichever came first.
func (e VulnException) StopsCoveringAt() time.Time {
	if e.RevokedAt != nil && e.RevokedAt.Before(e.ExpiresAt) {
		return *e.RevokedAt
	}
	return e.ExpiresAt
}

const vulnExceptionColumns = `id, org_id, vuln_id, image_id, host_id, reason, created_by, created_at, expires_at, revoked_at`

func scanVulnException(row pgx.Row) (VulnException, error) {
	var e VulnException
	err := row.Scan(&e.ID, &e.OrgID, &e.VulnID, &e.ImageID, &e.HostID, &e.Reason,
		&e.CreatedBy, &e.CreatedAt, &e.ExpiresAt, &e.RevokedAt)
	return e, err
}

// CreateVulnException stores an accepted risk for v.OrgID. Run it on a ForOrg
// store: row-level security refuses another organisation's id.
func (s *Store) CreateVulnException(ctx context.Context, v VulnException) (VulnException, error) {
	out, err := scanVulnException(s.pool.QueryRow(ctx, `
		INSERT INTO vuln_exceptions (org_id, vuln_id, image_id, host_id, reason, created_by, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING `+vulnExceptionColumns,
		v.OrgID, v.VulnID, v.ImageID, v.HostID, v.Reason, v.CreatedBy, v.ExpiresAt,
	))
	if err != nil {
		return VulnException{}, fmt.Errorf("store: CreateVulnException: %w", err)
	}
	return out, nil
}

// ListVulnExceptions returns the accepted risks of the store's organisation,
// newest first. Unless includeInactive is set, revoked and expired ones are
// left out. Run it on a ForOrg store.
func (s *Store) ListVulnExceptions(ctx context.Context, includeInactive bool, now time.Time) ([]VulnException, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+vulnExceptionColumns+` FROM vuln_exceptions
		WHERE $1::boolean OR (revoked_at IS NULL AND expires_at > $2)
		ORDER BY created_at DESC, id`,
		includeInactive, now,
	)
	if err != nil {
		return nil, fmt.Errorf("store: ListVulnExceptions: %w", err)
	}
	defer rows.Close()
	var out []VulnException
	for rows.Next() {
		e, err := scanVulnException(rows)
		if err != nil {
			return nil, fmt.Errorf("store: ListVulnExceptions: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: ListVulnExceptions: %w", err)
	}
	return out, nil
}

// RevokeVulnException ends an accepted risk at now. It returns ErrNotFound when
// there is no such record in the store's organisation or it is already revoked.
// Run it on a ForOrg store.
func (s *Store) RevokeVulnException(ctx context.Context, id uuid.UUID, now time.Time) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE vuln_exceptions SET revoked_at = $2
		WHERE id = $1 AND revoked_at IS NULL`,
		id, now,
	)
	if err != nil {
		return fmt.Errorf("store: RevokeVulnException: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("store: RevokeVulnException: %w", ErrNotFound)
	}
	return nil
}

// ActiveVulnExceptions returns the active accepted risks of the store's
// organisation. Run it on a ForOrg store; the owner pool sees every organisation.
func (s *Store) ActiveVulnExceptions(ctx context.Context, now time.Time) (ExceptionSet, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+vulnExceptionColumns+` FROM vuln_exceptions
		WHERE revoked_at IS NULL AND expires_at > $1
		ORDER BY created_at, id`,
		now,
	)
	return collectExceptions(rows, err)
}

// ActiveVulnExceptionsForOrg is ActiveVulnExceptions for background work on the
// owner pool (the alert evaluator), where row-level security does not apply, so
// the organisation is named in the query.
func (s *Store) ActiveVulnExceptionsForOrg(ctx context.Context, orgID uuid.UUID, now time.Time) (ExceptionSet, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+vulnExceptionColumns+` FROM vuln_exceptions
		WHERE org_id = $1 AND revoked_at IS NULL AND expires_at > $2
		ORDER BY created_at, id`,
		orgID, now,
	)
	return collectExceptions(rows, err)
}

// EndedVulnExceptionsForOrg returns the accepted risks of organisation orgID that
// stopped covering in (since, now], revoked or expired. It is for background work
// on the owner pool (the alert evaluator), so the organisation is named in the query.
func (s *Store) EndedVulnExceptionsForOrg(ctx context.Context, orgID uuid.UUID, since, now time.Time) ([]VulnException, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+vulnExceptionColumns+` FROM vuln_exceptions
		WHERE org_id = $1
		  AND LEAST(expires_at, COALESCE(revoked_at, expires_at)) > $2
		  AND LEAST(expires_at, COALESCE(revoked_at, expires_at)) <= $3
		ORDER BY created_at, id`,
		orgID, since, now,
	)
	if err != nil {
		return nil, fmt.Errorf("store: EndedVulnExceptionsForOrg: %w", err)
	}
	defer rows.Close()
	var out []VulnException
	for rows.Next() {
		e, err := scanVulnException(rows)
		if err != nil {
			return nil, fmt.Errorf("store: EndedVulnExceptionsForOrg: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: EndedVulnExceptionsForOrg: %w", err)
	}
	return out, nil
}

func collectExceptions(rows pgx.Rows, err error) (ExceptionSet, error) {
	if err != nil {
		return ExceptionSet{}, fmt.Errorf("store: ActiveVulnExceptions: %w", err)
	}
	defer rows.Close()
	var set ExceptionSet
	for rows.Next() {
		e, err := scanVulnException(rows)
		if err != nil {
			return ExceptionSet{}, fmt.Errorf("store: ActiveVulnExceptions: %w", err)
		}
		set.list = append(set.list, e)
	}
	if err := rows.Err(); err != nil {
		return ExceptionSet{}, fmt.Errorf("store: ActiveVulnExceptions: %w", err)
	}
	return set, nil
}
