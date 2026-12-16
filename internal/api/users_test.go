//go:build integration

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/audit"
	"github.com/alexseymer/haetae/internal/auth"
)

func patchUser(t *testing.T, c *client, id string, body any) (int, []byte) {
	t.Helper()
	status, _, b := c.do(http.MethodPatch, "/api/users/"+id, body)
	return status, b
}

func TestPatchUserRoleDisableEnableAndAudit(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	org, admin := e.addOrgWithUser("Acme", "admin@example.com", "admin")
	var created struct {
		User userJSON `json:"user"`
	}
	if s := admin.post("/api/users", map[string]string{
		"email": "member@example.com", "password": "another long passphrase", "role": "member",
	}, &created); s != http.StatusCreated {
		t.Fatalf("create member: %d", s)
	}
	memberID := created.User.ID
	memberUUID, err := uuid.Parse(memberID)
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := e.newToken("member@example.com", "read", time.Hour)
	member := e.newClient()
	if s := member.post("/api/login", map[string]string{"email": "member@example.com", "password": "another long passphrase"}, nil); s != http.StatusOK {
		t.Fatalf("member login: %d", s)
	}

	status, body := patchUser(t, admin, memberID, map[string]any{"role": "viewer"})
	if status != http.StatusOK {
		t.Fatalf("demote: %d %s", status, body)
	}
	var out struct {
		User userJSON `json:"user"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.User.Role != "viewer" || out.User.Email != "member@example.com" {
		t.Fatalf("demote body: %s (%v)", body, err)
	}
	if s := member.get("/api/me", nil); s != http.StatusOK {
		t.Fatalf("viewer session after role change: %d", s)
	}
	assertUserAudit(t, e, org.ID, memberID, map[string]any{"role": "viewer"})

	token := e.tokenClient(plain)
	if s := token.get("/api/me", nil); s != http.StatusOK {
		t.Fatalf("read token after demotion: %d, want 200", s)
	}

	status, body = patchUser(t, admin, memberID, map[string]any{"disabled": true})
	if status != http.StatusOK {
		t.Fatalf("disable: %d %s", status, body)
	}
	if s := member.get("/api/me", nil); s != http.StatusUnauthorized {
		t.Fatalf("disabled user's next request: %d, want 401", s)
	}
	if s := token.get("/api/me", nil); s != http.StatusUnauthorized {
		t.Fatalf("disabled user's token: %d, want 401", s)
	}
	assertUserAudit(t, e, org.ID, memberID, map[string]any{"disabled": true})

	var n int
	if err := e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM users WHERE id = $1`, memberUUID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("user row after disable: n=%d err=%v", n, err)
	}
	var revoked *time.Time
	if err := e.st.Pool().QueryRow(ctx, `SELECT revoked_at FROM api_tokens WHERE created_by = $1`, memberUUID).Scan(&revoked); err != nil || revoked == nil {
		t.Fatalf("token revoked_at = %v, err %v", revoked, err)
	}

	status, body = patchUser(t, admin, memberID, map[string]any{"disabled": false})
	if status != http.StatusOK {
		t.Fatalf("enable: %d %s", status, body)
	}
	if s := member.get("/api/me", nil); s != http.StatusUnauthorized {
		t.Fatalf("old session after enable: %d, want 401", s)
	}
	if s := token.get("/api/me", nil); s != http.StatusUnauthorized {
		t.Fatalf("token after enable: %d, want 401 (enabling must not restore tokens)", s)
	}
	again := e.newClient()
	if s := again.post("/api/login", map[string]string{"email": "member@example.com", "password": "another long passphrase"}, nil); s != http.StatusOK {
		t.Fatalf("login after enable: %d", s)
	}
	assertUserAudit(t, e, org.ID, memberID, map[string]any{"disabled": false})
}

func TestPatchUserRejectsLastAdmin(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	org, admin := e.addOrgWithUser("Acme", "only@example.com", "admin")
	u, err := e.st.UserByEmail(ctx, "only@example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []map[string]any{{"role": "member"}, {"disabled": true}, {"role": "viewer", "disabled": true}} {
		status, raw := patchUser(t, admin, u.ID.String(), body)
		if status != http.StatusConflict || !strings.Contains(string(raw), "the last administrator cannot be demoted or disabled") {
			t.Fatalf("body %v: %d %s", body, status, raw)
		}
	}
	got, err := e.st.UserByEmail(ctx, "only@example.com")
	if err != nil || got.Role != "admin" || got.DisabledAt != nil {
		t.Fatalf("last admin changed: %+v %v", got, err)
	}
	var n int
	if err := e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM users WHERE org_id = $1`, org.ID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("users = %d, %v", n, err)
	}
	if s := admin.get("/api/me", nil); s != http.StatusOK {
		t.Fatalf("admin session after refused change: %d", s)
	}
}

func TestPatchUserConcurrentDemotion(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	org, first := e.addOrgWithUser("Acme", "a@example.com", "admin")
	hash, err := auth.HashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	secondUser, err := e.st.CreateUser(ctx, org.ID, "b@example.com", hash, "admin")
	if err != nil {
		t.Fatal(err)
	}
	firstUser, err := e.st.UserByEmail(ctx, "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	second := e.newClient()
	if s := second.post("/api/login", map[string]string{"email": "b@example.com", "password": testPassword}, nil); s != http.StatusOK {
		t.Fatalf("second login: %d", s)
	}

	var wg sync.WaitGroup
	codes := make([]int, 2)
	bodies := make([][]byte, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		codes[0], bodies[0] = patchUser(t, first, secondUser.ID.String(), map[string]any{"role": "member"})
	}()
	go func() {
		defer wg.Done()
		codes[1], bodies[1] = patchUser(t, second, firstUser.ID.String(), map[string]any{"role": "member"})
	}()
	wg.Wait()

	// The loser is refused either by the last-administrator lock (409) or,
	// when the winner committed before the loser's request was
	// authenticated, by the role check because the loser is no longer an
	// administrator (403). Both leave exactly one active administrator.
	ok, refused := 0, 0
	for i, status := range codes {
		switch status {
		case http.StatusOK:
			ok++
		case http.StatusForbidden:
			refused++
		case http.StatusConflict:
			refused++
			if !strings.Contains(string(bodies[i]), "the last administrator cannot be demoted or disabled") {
				t.Fatalf("409 body: %s", bodies[i])
			}
		default:
			t.Fatalf("status %d: %s", status, bodies[i])
		}
	}
	if ok != 1 || refused != 1 {
		t.Fatalf("statuses %v, want one 200 and one 409 or 403", codes)
	}
	var n int
	if err := e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM users WHERE org_id = $1 AND role = 'admin' AND disabled_at IS NULL`, org.ID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("active admins = %d, %v", n, err)
	}
	if err := e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM users WHERE org_id = $1`, org.ID).Scan(&n); err != nil || n != 2 {
		t.Fatalf("users = %d, %v", n, err)
	}
}

func TestPatchUserForbiddenUnknownAndInvalid(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	orgA, adminA := e.addOrgWithUser("A", "a@example.com", "admin")
	_, adminB := e.addOrgWithUser("B", "b@example.com", "admin")
	userB, err := e.st.UserByEmail(ctx, "b@example.com")
	if err != nil {
		t.Fatal(err)
	}
	hash, err := auth.HashPassword("another long passphrase")
	if err != nil {
		t.Fatal(err)
	}
	member, err := e.st.CreateUser(ctx, orgA.ID, "member@example.com", hash, "member")
	if err != nil {
		t.Fatal(err)
	}
	memberC := e.newClient()
	if s := memberC.post("/api/login", map[string]string{"email": "member@example.com", "password": "another long passphrase"}, nil); s != http.StatusOK {
		t.Fatalf("member login: %d", s)
	}
	adminAUser, err := e.st.UserByEmail(ctx, "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if status, body := patchUser(t, memberC, adminAUser.ID.String(), map[string]any{"role": "member"}); status != http.StatusForbidden {
		t.Fatalf("member patch: %d %s, want 403", status, body)
	}
	if got, _ := e.st.UserByEmail(ctx, "a@example.com"); got.Role != "admin" {
		t.Fatalf("member changed the administrator: %+v", got)
	}

	if status, body := patchUser(t, adminA, userB.ID.String(), map[string]any{"role": "viewer"}); status != http.StatusNotFound {
		t.Fatalf("other org: %d %s, want 404", status, body)
	}
	if got, _ := e.st.UserByEmail(ctx, "b@example.com"); got.Role != "admin" {
		t.Fatalf("other org's user changed: %+v", got)
	}
	_ = adminB
	if status, _ := patchUser(t, adminA, uuid.New().String(), map[string]any{"role": "viewer"}); status != http.StatusNotFound {
		t.Fatalf("unknown user: %d, want 404", status)
	}
	if status, _ := patchUser(t, adminA, "not-a-uuid", map[string]any{"role": "viewer"}); status != http.StatusNotFound {
		t.Fatalf("bad id: %d, want 404", status)
	}
	if status, body := patchUser(t, adminA, member.ID.String(), map[string]any{}); status != http.StatusBadRequest || !strings.Contains(string(body), "set a role or disabled") {
		t.Fatalf("empty body: %d %s", status, body)
	}
	if status, body := patchUser(t, adminA, member.ID.String(), map[string]any{"role": "root"}); status != http.StatusBadRequest || !strings.Contains(string(body), "role must be admin, member or viewer") {
		t.Fatalf("bad role: %d %s", status, body)
	}
	if got, _ := e.st.UserByEmail(ctx, "member@example.com"); got.Role != "member" {
		t.Fatalf("invalid patch changed the user: %+v", got)
	}
}

func TestPatchUserDemotionStopsPrivilegedTokens(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	org, _ := e.addOrgWithUser("Acme", "admin@example.com", "admin")
	hash, err := auth.HashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.CreateUser(ctx, org.ID, "keeper@example.com", hash, "admin"); err != nil {
		t.Fatal(err)
	}
	keeper := e.newClient()
	if s := keeper.post("/api/login", map[string]string{"email": "keeper@example.com", "password": testPassword}, nil); s != http.StatusOK {
		t.Fatalf("keeper login: %d", s)
	}
	target, err := e.st.UserByEmail(ctx, "admin@example.com")
	if err != nil {
		t.Fatal(err)
	}
	restartPlain, restartTok := e.newToken("admin@example.com", "restart", time.Hour)
	updatePlain, _ := e.newToken("admin@example.com", "update", time.Hour)
	adminPlain, _ := e.newToken("admin@example.com", "admin", time.Hour)
	readPlain, _ := e.newToken("admin@example.com", "read", time.Hour)

	status, body := patchUser(t, keeper, target.ID.String(), map[string]any{"role": "member"})
	if status != http.StatusOK {
		t.Fatalf("demote: %d %s", status, body)
	}
	for _, plain := range []string{restartPlain, updatePlain, adminPlain} {
		if s := e.tokenClient(plain).get("/api/me", nil); s != http.StatusUnauthorized {
			t.Fatalf("privileged token after demotion: %d, want 401", s)
		}
	}
	if s := e.tokenClient(readPlain).get("/api/me", nil); s != http.StatusOK {
		t.Fatalf("read token after demotion: %d, want 200", s)
	}
	var revoked *time.Time
	if err := e.st.Pool().QueryRow(ctx, `SELECT revoked_at FROM api_tokens WHERE id = $1`, restartTok.ID).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	if revoked != nil {
		t.Fatal("a role change revoked the token; the role check should refuse it while it stays active")
	}
}

// assertUserAudit checks that a user_update row for this user id carries
// exactly the wanted detail. Target holds the email, which the audit log
// redacts, so rows are matched on Detail.user_id. Rows written within one
// clock tick have no reliable order, so any matching row counts.
func assertUserAudit(t *testing.T, e *env, orgID uuid.UUID, userID string, want map[string]any) {
	t.Helper()
	want["user_id"] = userID
	var seen []map[string]any
	for _, row := range findAudit(t, e.st, orgID, audit.ActionUserUpdate) {
		var d map[string]any
		if err := json.Unmarshal(row.Detail, &d); err != nil {
			t.Fatal(err)
		}
		if d["user_id"] != userID {
			continue
		}
		seen = append(seen, d)
		if row.ActorKind != audit.ActorUser || row.Trigger != audit.TriggerUI || row.Result != "ok" || row.ActorID == nil {
			t.Fatalf("audit row %+v", row)
		}
		if sameDetail(d, want) {
			return
		}
	}
	t.Fatalf("no user_update audit with detail %+v for %s; seen %+v", want, userID, seen)
}

func sameDetail(got, want map[string]any) bool {
	if len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

// TestUsersShowDisabled: the user list and the PATCH answer say whether a
// user is disabled, so a client can show Disable or Enable (I-06).
func TestUsersShowDisabled(t *testing.T) {
	e := newEnv(t)
	_, admin := e.addOrgWithUser("Acme", "admin@example.com", "admin")
	var created struct {
		User userJSON `json:"user"`
	}
	if s := admin.post("/api/users", map[string]string{
		"email": "member@example.com", "password": "another long passphrase", "role": "member",
	}, &created); s != http.StatusCreated {
		t.Fatalf("create member: %d", s)
	}
	if created.User.Disabled {
		t.Fatal("a new user is disabled")
	}
	disabledOf := func() bool {
		t.Helper()
		var list struct {
			Users []userJSON `json:"users"`
		}
		if s := admin.get("/api/users", &list); s != http.StatusOK {
			t.Fatalf("list users: %d", s)
		}
		for _, u := range list.Users {
			if u.ID == created.User.ID {
				return u.Disabled
			}
		}
		t.Fatal("member not in the list")
		return false
	}
	if disabledOf() {
		t.Fatal("list shows a new user as disabled")
	}
	for _, want := range []bool{true, false} {
		status, body := patchUser(t, admin, created.User.ID, map[string]any{"disabled": want})
		if status != http.StatusOK {
			t.Fatalf("patch disabled=%v: %d %s", want, status, body)
		}
		var out struct {
			User userJSON `json:"user"`
		}
		if err := json.Unmarshal(body, &out); err != nil || out.User.Disabled != want {
			t.Fatalf("patch answer disabled = %v (%v), want %v: %s", out.User.Disabled, err, want, body)
		}
		if got := disabledOf(); got != want {
			t.Fatalf("list disabled = %v, want %v", got, want)
		}
	}
}
