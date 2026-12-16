//go:build integration

package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/alexseymer/haetae/internal/auth"
	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/store/storetest"
)

func TestUpdateUserAppliesRoleAndDisabled(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, err := s.CreateOrg(ctx, "users")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser(ctx, org.ID, "admin@example.com", "hash-admin", "admin"); err != nil {
		t.Fatal(err)
	}
	member, err := s.CreateUser(ctx, org.ID, "member@example.com", "hash-member", "member")
	if err != nil {
		t.Fatal(err)
	}
	viewer := "viewer"
	now := time.Now().UTC()
	updated, err := s.ForOrg(org.ID).UpdateUser(ctx, org.ID, member.ID, &viewer, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Role != "viewer" || updated.PasswordHash != "" || updated.DisabledAt != nil {
		t.Fatalf("updated = %+v", updated)
	}
	full, err := s.UserByEmail(ctx, "member@example.com")
	if err != nil || full.Role != "viewer" || full.PasswordHash != "hash-member" {
		t.Fatalf("stored user = %+v, %v", full, err)
	}

	yes := true
	disabled, err := s.ForOrg(org.ID).UpdateUser(ctx, org.ID, member.ID, nil, &yes, now)
	if err != nil || disabled.DisabledAt == nil || disabled.Role != "viewer" {
		t.Fatalf("disable = %+v, %v", disabled, err)
	}
	no := false
	enabled, err := s.ForOrg(org.ID).UpdateUser(ctx, org.ID, member.ID, nil, &no, now)
	if err != nil || enabled.DisabledAt != nil || enabled.Role != "viewer" {
		t.Fatalf("enable = %+v, %v", enabled, err)
	}
	var n int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM users WHERE org_id = $1`, org.ID).Scan(&n); err != nil || n != 2 {
		t.Fatalf("users = %d, %v (a user was deleted)", n, err)
	}
}

func TestUpdateUserRefusesLastAdmin(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, err := s.CreateOrg(ctx, "last")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := s.CreateUser(ctx, org.ID, "only@example.com", "hash", "admin")
	if err != nil {
		t.Fatal(err)
	}
	member := "member"
	yes := true
	cases := []struct {
		name     string
		role     *string
		disabled *bool
	}{
		{"demote", &member, nil},
		{"disable", nil, &yes},
	}
	for _, pool := range []struct {
		name string
		st   *store.Store
	}{
		{"owner pool", s},
		{"application role", s.ForOrg(org.ID)},
	} {
		t.Run(pool.name, func(t *testing.T) {
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					_, err := pool.st.UpdateUser(ctx, org.ID, admin.ID, tc.role, tc.disabled, time.Now())
					if !errors.Is(err, store.ErrLastAdmin) {
						t.Fatalf("got %v, want ErrLastAdmin", err)
					}
					got, err := s.UserByEmail(ctx, "only@example.com")
					if err != nil || got.Role != "admin" || got.DisabledAt != nil {
						t.Fatalf("user after refused change = %+v, %v", got, err)
					}
				})
			}
		})
	}
}

func TestUserUpdateTriggerKeepsOneAdmin(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, err := s.CreateOrg(ctx, "trigger")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := s.CreateUser(ctx, org.ID, "admin@example.com", "hash", "admin")
	if err != nil {
		t.Fatal(err)
	}
	scoped := s.ForOrg(org.ID)
	err = scoped.ExecForTest(ctx, `UPDATE users SET role = 'member' WHERE id = $1`, admin.ID)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.ConstraintName != "users_one_admin" {
		t.Fatalf("demote last admin via application role: %v", err)
	}
	err = scoped.ExecForTest(ctx, `UPDATE users SET disabled_at = now() WHERE id = $1`, admin.ID)
	pgErr = nil
	if !errors.As(err, &pgErr) || pgErr.ConstraintName != "users_one_admin" {
		t.Fatalf("disable last admin via application role: %v", err)
	}
	got, err := s.UserByEmail(ctx, "admin@example.com")
	if err != nil || got.Role != "admin" || got.DisabledAt != nil {
		t.Fatalf("trigger did not keep the administrator: %+v, %v", got, err)
	}

	second, err := s.CreateUser(ctx, org.ID, "second@example.com", "hash", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := scoped.ExecForTest(ctx, `UPDATE users SET role = 'viewer' WHERE id = $1`, admin.ID); err != nil {
		t.Fatalf("demote one of two admins: %v", err)
	}
	err = scoped.ExecForTest(ctx, `UPDATE users SET disabled_at = now() WHERE id = $1`, second.ID)
	pgErr = nil
	if !errors.As(err, &pgErr) || pgErr.ConstraintName != "users_one_admin" {
		t.Fatalf("disable the remaining administrator: %v", err)
	}
	var n int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM users WHERE org_id = $1 AND role = 'admin' AND disabled_at IS NULL`, org.ID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("active admins = %d, %v", n, err)
	}
}

func TestUpdateUserOtherOrgIsNotFound(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	orgA, err := s.CreateOrg(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	orgB, err := s.CreateOrg(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser(ctx, orgA.ID, "a@example.com", "hash", "admin"); err != nil {
		t.Fatal(err)
	}
	userB, err := s.CreateUser(ctx, orgB.ID, "b@example.com", "hash", "admin")
	if err != nil {
		t.Fatal(err)
	}
	viewer := "viewer"
	_, err = s.ForOrg(orgA.ID).UpdateUser(ctx, orgA.ID, userB.ID, &viewer, nil, time.Now())
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("other org: got %v, want ErrNotFound", err)
	}
	_, err = s.ForOrg(orgA.ID).UpdateUser(ctx, orgA.ID, uuid.New(), &viewer, nil, time.Now())
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown user: got %v, want ErrNotFound", err)
	}
	got, err := s.UserByEmail(ctx, "b@example.com")
	if err != nil || got.Role != "admin" {
		t.Fatalf("other org's user changed: %+v, %v", got, err)
	}
}

func TestChangePasswordRevokesAPITokens(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, err := s.CreateOrg(ctx, "pw")
	if err != nil {
		t.Fatal(err)
	}
	user, err := s.CreateUser(ctx, org.ID, "admin@example.com", "old-hash", "admin")
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.CreateUser(ctx, org.ID, "member@example.com", "hash", "member")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	plain, _, err := s.CreateAPIToken(ctx, org.ID, user.ID, "mine", "read", now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	otherPlain, _, err := s.CreateAPIToken(ctx, org.ID, other.ID, "theirs", "read", now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"keep", "drop"} {
		if err := s.CreateSession(ctx, user.ID, org.ID, []byte(h), now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.ChangePassword(ctx, org.ID, user.ID, "new-hash", []byte("keep")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.APITokenByHash(ctx, auth.HashToken(plain), now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("token after password change: %v, want ErrNotFound", err)
	}
	if _, err := s.APITokenByHash(ctx, auth.HashToken(otherPlain), now); err != nil {
		t.Fatalf("another user's token was revoked: %v", err)
	}
	var n int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM sessions WHERE user_id = $1`, user.ID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("sessions = %d, %v, want the one that changed the password", n, err)
	}
	if got, _ := s.UserByEmail(ctx, "admin@example.com"); got.PasswordHash != "new-hash" {
		t.Fatal("password hash not changed")
	}
}

// TestUpdateUserConcurrentDemotionKeepsOneAdmin: two administrators demote
// each other at the same time through the application role. The lock on the
// active administrator rows serialises them: exactly one succeeds, the other
// gets ErrLastAdmin.
func TestUpdateUserConcurrentDemotionKeepsOneAdmin(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, err := s.CreateOrg(ctx, "race")
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.CreateUser(ctx, org.ID, "a@race.test", "hash", "admin")
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateUser(ctx, org.ID, "b@race.test", "hash", "admin")
	if err != nil {
		t.Fatal(err)
	}
	member := "member"
	app := s.ForOrg(org.ID)
	for round := 0; round < 20; round++ {
		start := make(chan struct{})
		errs := make(chan error, 2)
		for _, id := range []uuid.UUID{a.ID, b.ID} {
			go func(id uuid.UUID) {
				<-start
				_, err := app.UpdateUser(ctx, org.ID, id, &member, nil, time.Now())
				errs <- err
			}(id)
		}
		close(start)
		ok, last := 0, 0
		for i := 0; i < 2; i++ {
			switch err := <-errs; {
			case err == nil:
				ok++
			case errors.Is(err, store.ErrLastAdmin):
				last++
			default:
				t.Fatalf("round %d: %v", round, err)
			}
		}
		if ok != 1 || last != 1 {
			t.Fatalf("round %d: ok=%d last=%d, want 1 and 1", round, ok, last)
		}
		var n int
		if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM users WHERE org_id = $1 AND role = 'admin' AND disabled_at IS NULL`, org.ID).Scan(&n); err != nil || n != 1 {
			t.Fatalf("round %d: active admins = %d, %v", round, n, err)
		}
		// Restore both administrators for the next round.
		admin := "admin"
		for _, id := range []uuid.UUID{a.ID, b.ID} {
			if _, err := s.UpdateUser(ctx, org.ID, id, &admin, nil, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
	}
}
