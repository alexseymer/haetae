package store

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/alexseymer/haetae/internal/auth"
)

// APITokenPrefix starts every API token, so a leaked value is recognisable
// (and matched by the redaction rules).
const APITokenPrefix = "hae_"

// MaxAPITokenLifetime is the longest a token may live (ADR 0004).
const MaxAPITokenLifetime = 90 * 24 * time.Hour

// APIToken is an API token's record. It never carries the token or its hash.
type APIToken struct {
	ID         uuid.UUID
	OrgID      uuid.UUID
	Name       string
	Scope      string
	CreatedBy  uuid.UUID
	CreatedAt  time.Time
	ExpiresAt  time.Time
	RevokedAt  *time.Time
	LastUsedAt *time.Time
}

// APITokenPrincipal is who a valid token acts as: its creator, with the
// creator's current role.
type APITokenPrincipal struct {
	TokenID uuid.UUID
	OrgID   uuid.UUID
	UserID  uuid.UUID
	Email   string
	Role    string
	Scope   string
}

const apiTokenCols = `id, org_id, name, scope, created_by, created_at, expires_at, revoked_at, last_used_at` //nolint:gosec // G101: a column list, not a credential

func scanAPIToken(row pgx.Row) (APIToken, error) {
	var t APIToken
	err := row.Scan(&t.ID, &t.OrgID, &t.Name, &t.Scope, &t.CreatedBy, &t.CreatedAt, &t.ExpiresAt, &t.RevokedAt, &t.LastUsedAt)
	return t, err
}

// CreateAPIToken makes a new token for the creator in an organisation. It
// returns the plain value once; only its hash is stored. The expiry must be
// in the future and at most MaxAPITokenLifetime away.
func (s *Store) CreateAPIToken(ctx context.Context, orgID, createdBy uuid.UUID, name, scope string, expiresAt time.Time) (string, APIToken, error) {
	now := time.Now()
	if !expiresAt.After(now) || expiresAt.After(now.Add(MaxAPITokenLifetime)) {
		return "", APIToken{}, errors.New("store: CreateAPIToken: expiry must be within 90 days")
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", APIToken{}, fmt.Errorf("store: CreateAPIToken: random: %w", err)
	}
	plain := APITokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	t, err := scanAPIToken(s.pool.QueryRow(ctx, `
		INSERT INTO api_tokens (org_id, name, token_hash, scope, created_by, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6)
		RETURNING `+apiTokenCols,
		orgID, name, auth.HashToken(plain), scope, createdBy, expiresAt))
	if err != nil {
		return "", APIToken{}, fmt.Errorf("store: CreateAPIToken: %w", err)
	}
	return plain, t, nil
}

// APITokenByHash returns the principal for a token hash. It is the only read
// that is not scoped by organisation: the organisation comes from the row.
// ErrNotFound covers unknown, expired, revoked, a disabled or missing creator,
// and a creator without the administrator role for a scope that needs one.
func (s *Store) APITokenByHash(ctx context.Context, tokenHash []byte, now time.Time) (APITokenPrincipal, error) {
	var p APITokenPrincipal
	err := s.pool.QueryRow(ctx, `
		SELECT t.id, t.org_id, u.id, u.email, u.role, t.scope
		FROM api_tokens t
		JOIN users u ON u.org_id = t.org_id AND u.id = t.created_by
		WHERE t.token_hash = $1
		  AND t.revoked_at IS NULL
		  AND t.expires_at > $2
		  AND u.disabled_at IS NULL
		  AND (t.scope = 'read' OR u.role = 'admin')`, tokenHash, now,
	).Scan(&p.TokenID, &p.OrgID, &p.UserID, &p.Email, &p.Role, &p.Scope)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return APITokenPrincipal{}, fmt.Errorf("store: APITokenByHash: %w", ErrNotFound)
		}
		return APITokenPrincipal{}, fmt.Errorf("store: APITokenByHash: %w", err)
	}
	return p, nil
}

// TouchAPIToken records a use of a token.
func (s *Store) TouchAPIToken(ctx context.Context, orgID, id uuid.UUID, now time.Time) error {
	tag, err := s.pool.Exec(ctx, `UPDATE api_tokens SET last_used_at = $3 WHERE org_id = $1 AND id = $2`, orgID, id, now)
	if err != nil {
		return fmt.Errorf("store: TouchAPIToken: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("store: TouchAPIToken: %w", ErrNotFound)
	}
	return nil
}

// ListAPITokens returns an organisation's tokens, newest first, revoked ones
// included.
func (s *Store) ListAPITokens(ctx context.Context, orgID uuid.UUID) ([]APIToken, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+apiTokenCols+` FROM api_tokens
		WHERE org_id = $1 ORDER BY created_at DESC, id DESC`, orgID)
	if err != nil {
		return nil, fmt.Errorf("store: ListAPITokens: %w", err)
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		t, err := scanAPIToken(rows)
		if err != nil {
			return nil, fmt.Errorf("store: ListAPITokens: %w", err)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: ListAPITokens: %w", err)
	}
	return out, nil
}

// RevokeAPIToken revokes one active token of an organisation. It is never
// deleted.
func (s *Store) RevokeAPIToken(ctx context.Context, orgID, id uuid.UUID, now time.Time) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE api_tokens SET revoked_at = $3
		WHERE org_id = $1 AND id = $2 AND revoked_at IS NULL`, orgID, id, now)
	if err != nil {
		return fmt.Errorf("store: RevokeAPIToken: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("store: RevokeAPIToken: %w", ErrNotFound)
	}
	return nil
}

// RevokeUserAPITokens revokes all active tokens a user created in an
// organisation. It is used when a user is disabled and when the password changes.
func (s *Store) RevokeUserAPITokens(ctx context.Context, orgID, userID uuid.UUID, now time.Time) error {
	if _, err := s.pool.Exec(ctx, `
		UPDATE api_tokens SET revoked_at = $3
		WHERE org_id = $1 AND created_by = $2 AND revoked_at IS NULL`, orgID, userID, now); err != nil {
		return fmt.Errorf("store: RevokeUserAPITokens: %w", err)
	}
	return nil
}
