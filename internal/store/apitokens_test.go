//go:build integration

package store_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/alexseymer/haetae/internal/auth"
	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/store/storetest"
)

type tokenFixture struct {
	s          *store.Store
	orgA, orgB store.Org
	adminA     store.User
	memberA    store.User
	adminB     store.User
}

func newTokenFixture(t *testing.T) tokenFixture {
	t.Helper()
	s := storetest.New(t)
	ctx := context.Background()
	var f tokenFixture
	f.s = s
	var err error
	if f.orgA, err = s.CreateOrg(ctx, "tokens-a"); err != nil {
		t.Fatal(err)
	}
	if f.orgB, err = s.CreateOrg(ctx, "tokens-b"); err != nil {
		t.Fatal(err)
	}
	if f.adminA, err = s.CreateUser(ctx, f.orgA.ID, "admin-a@example.com", "hash", "admin"); err != nil {
		t.Fatal(err)
	}
	if f.memberA, err = s.CreateUser(ctx, f.orgA.ID, "member-a@example.com", "hash", "member"); err != nil {
		t.Fatal(err)
	}
	if f.adminB, err = s.CreateUser(ctx, f.orgB.ID, "admin-b@example.com", "hash", "admin"); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f tokenFixture) create(t *testing.T, orgID, creator uuid.UUID, scope string, expires time.Time) (string, store.APIToken) {
	t.Helper()
	plain, tok, err := f.s.CreateAPIToken(context.Background(), orgID, creator, "ci", scope, expires)
	if err != nil {
		t.Fatal(err)
	}
	return plain, tok
}

func (f tokenFixture) lookup(plain string, now time.Time) (store.APITokenPrincipal, error) {
	return f.s.APITokenByHash(context.Background(), auth.HashToken(plain), now)
}

func TestAPITokenCreateAndLookup(t *testing.T) {
	f := newTokenFixture(t)
	now := time.Now()
	plain, tok := f.create(t, f.orgA.ID, f.adminA.ID, "admin", now.Add(time.Hour))
	if !strings.HasPrefix(plain, store.APITokenPrefix) || len(plain) != len(store.APITokenPrefix)+43 {
		t.Fatalf("token %q: want hae_ + 43 base64url characters", plain)
	}
	p, err := f.lookup(plain, now)
	if err != nil {
		t.Fatalf("lookup by hash: %v", err)
	}
	if p.TokenID != tok.ID || p.OrgID != f.orgA.ID || p.UserID != f.adminA.ID || p.Email != f.adminA.Email || p.Role != "admin" || p.Scope != "admin" {
		t.Fatalf("principal %+v", p)
	}
	if _, err := f.lookup(plain+"x", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("wrong token: want ErrNotFound, got %v", err)
	}
}

func TestAPITokenStoredOnlyAsHash(t *testing.T) {
	f := newTokenFixture(t)
	plain, _ := f.create(t, f.orgA.ID, f.adminA.ID, "read", time.Now().Add(time.Hour))
	var n int
	if err := f.s.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM api_tokens WHERE token_hash = $1`, []byte(plain)).Scan(&n); err != nil || n != 0 {
		t.Fatalf("plain token found in the table: n=%d err=%v", n, err)
	}
}

func TestAPITokenExpiry(t *testing.T) {
	f := newTokenFixture(t)
	now := time.Now()
	plain, _ := f.create(t, f.orgA.ID, f.adminA.ID, "read", now.Add(time.Hour))
	if _, err := f.lookup(plain, now.Add(2*time.Hour)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired token: want ErrNotFound, got %v", err)
	}
}

func TestAPITokenExpiryLimit(t *testing.T) {
	f := newTokenFixture(t)
	ctx := context.Background()
	if _, _, err := f.s.CreateAPIToken(ctx, f.orgA.ID, f.adminA.ID, "long", "read", time.Now().Add(91*24*time.Hour)); err == nil {
		t.Fatal("a 91-day token was accepted")
	}
	if _, _, err := f.s.CreateAPIToken(ctx, f.orgA.ID, f.adminA.ID, "past", "read", time.Now().Add(-time.Minute)); err == nil {
		t.Fatal("an expired token was accepted")
	}
}

func TestAPITokenRevoke(t *testing.T) {
	f := newTokenFixture(t)
	ctx := context.Background()
	now := time.Now()
	plain, tok := f.create(t, f.orgA.ID, f.adminA.ID, "read", now.Add(time.Hour))
	if err := f.s.RevokeAPIToken(ctx, f.orgA.ID, tok.ID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.lookup(plain, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoked token: want ErrNotFound, got %v", err)
	}
	if err := f.s.RevokeAPIToken(ctx, f.orgA.ID, tok.ID, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoking twice: want ErrNotFound, got %v", err)
	}
}

func TestAPITokenRevokeInOtherOrgIsNotFound(t *testing.T) {
	f := newTokenFixture(t)
	ctx := context.Background()
	now := time.Now()
	plain, tok := f.create(t, f.orgA.ID, f.adminA.ID, "read", now.Add(time.Hour))
	if err := f.s.RevokeAPIToken(ctx, f.orgB.ID, tok.ID, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoke from another org: want ErrNotFound, got %v", err)
	}
	if _, err := f.lookup(plain, now); err != nil {
		t.Fatalf("token was affected by another org's revoke: %v", err)
	}
}

func TestAPITokenDisabledCreator(t *testing.T) {
	f := newTokenFixture(t)
	ctx := context.Background()
	now := time.Now()
	plain, _ := f.create(t, f.orgA.ID, f.memberA.ID, "read", now.Add(time.Hour))
	if _, err := f.s.Pool().Exec(ctx, `UPDATE users SET disabled_at = now() WHERE id = $1`, f.memberA.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.lookup(plain, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("disabled creator: want ErrNotFound, got %v", err)
	}
}

func TestAPITokenScopeNeedsCreatorAdmin(t *testing.T) {
	f := newTokenFixture(t)
	ctx := context.Background()
	now := time.Now()
	readPlain, _ := f.create(t, f.orgA.ID, f.memberA.ID, "read", now.Add(time.Hour))
	if _, err := f.lookup(readPlain, now); err != nil {
		t.Fatalf("read token of a member: %v", err)
	}
	restartPlain, _ := f.create(t, f.orgA.ID, f.memberA.ID, "restart", now.Add(time.Hour))
	if _, err := f.lookup(restartPlain, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("restart token of a member: want ErrNotFound, got %v", err)
	}

	// Demoting an administrator stops that administrator's admin tokens; read
	// tokens keep working.
	adminPlain, _ := f.create(t, f.orgA.ID, f.adminA.ID, "admin", now.Add(time.Hour))
	adminRead, _ := f.create(t, f.orgA.ID, f.adminA.ID, "read", now.Add(time.Hour))
	if _, err := f.s.Pool().Exec(ctx, `UPDATE users SET role = 'member' WHERE id = $1`, f.adminA.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.lookup(adminPlain, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("admin token of a demoted creator: want ErrNotFound, got %v", err)
	}
	if p, err := f.lookup(adminRead, now); err != nil || p.Role != "member" {
		t.Fatalf("read token of a demoted creator: %+v %v", p, err)
	}
}

func TestAPITokenCreatorMustBelongToOrg(t *testing.T) {
	f := newTokenFixture(t)
	_, _, err := f.s.CreateAPIToken(context.Background(), f.orgA.ID, f.adminB.ID, "cross", "read", time.Now().Add(time.Hour))
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "23503" {
		t.Fatalf("token of org A bound to a user of org B: want foreign key error, got %v", err)
	}
}

func TestAPITokenListIsScopedAndHashFree(t *testing.T) {
	f := newTokenFixture(t)
	ctx := context.Background()
	now := time.Now()
	f.create(t, f.orgA.ID, f.adminA.ID, "read", now.Add(time.Hour))
	f.create(t, f.orgA.ID, f.adminA.ID, "admin", now.Add(time.Hour))
	f.create(t, f.orgB.ID, f.adminB.ID, "read", now.Add(time.Hour))

	if typ := reflect.TypeOf(store.APIToken{}); hasField(typ, "TokenHash") || hasField(typ, "Hash") {
		t.Fatal("APIToken carries a hash field")
	}
	listA, err := f.s.ListAPITokens(ctx, f.orgA.ID)
	if err != nil || len(listA) != 2 {
		t.Fatalf("org A list: %d tokens, err %v", len(listA), err)
	}
	if listA[0].CreatedAt.Before(listA[1].CreatedAt) {
		t.Fatal("list is not newest first")
	}
	for _, tok := range listA {
		if tok.OrgID != f.orgA.ID {
			t.Fatalf("org A list holds a token of org %s", tok.OrgID)
		}
	}
	listB, err := f.s.ListAPITokens(ctx, f.orgB.ID)
	if err != nil || len(listB) != 1 {
		t.Fatalf("org B list: %d tokens, err %v", len(listB), err)
	}
}

func TestRevokeUserAPITokens(t *testing.T) {
	f := newTokenFixture(t)
	ctx := context.Background()
	now := time.Now()
	mine, _ := f.create(t, f.orgA.ID, f.adminA.ID, "read", now.Add(time.Hour))
	mine2, _ := f.create(t, f.orgA.ID, f.adminA.ID, "admin", now.Add(time.Hour))
	other, _ := f.create(t, f.orgA.ID, f.memberA.ID, "read", now.Add(time.Hour))
	if err := f.s.RevokeUserAPITokens(ctx, f.orgA.ID, f.adminA.ID, now); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{mine, mine2} {
		if _, err := f.lookup(p, now); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("revoked user's token still works: %v", err)
		}
	}
	if _, err := f.lookup(other, now); err != nil {
		t.Fatalf("another user's token was revoked: %v", err)
	}
	// Running it again changes nothing: the tokens stay revoked.
	if _, err := f.lookup(mine, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("revoked token came back")
	}
}

func TestTouchAPITokenIsScoped(t *testing.T) {
	f := newTokenFixture(t)
	ctx := context.Background()
	now := time.Now()
	_, tok := f.create(t, f.orgA.ID, f.adminA.ID, "read", now.Add(time.Hour))
	if err := f.s.TouchAPIToken(ctx, f.orgB.ID, tok.ID, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("touch from another org: want ErrNotFound, got %v", err)
	}
	if err := f.s.TouchAPIToken(ctx, f.orgA.ID, tok.ID, now); err != nil {
		t.Fatal(err)
	}
	list, _ := f.s.ListAPITokens(ctx, f.orgA.ID)
	if len(list) != 1 || list[0].LastUsedAt == nil {
		t.Fatal("last_used_at not set")
	}
}

func TestRestrictedRoleCannotReadAPITokens(t *testing.T) {
	f := newTokenFixture(t)
	ctx := context.Background()
	f.create(t, f.orgA.ID, f.adminA.ID, "read", time.Now().Add(time.Hour))
	a := f.s.ForOrg(f.orgA.ID)
	for _, stmt := range []string{
		"SELECT * FROM api_tokens",
		"SELECT token_hash FROM api_tokens",
		"UPDATE api_tokens SET revoked_at = now()",
	} {
		err := a.ExecForTest(ctx, stmt)
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s: want permission denied, got %v", stmt, err)
		}
	}
}

func hasField(t reflect.Type, name string) bool {
	_, ok := t.FieldByName(name)
	return ok
}
