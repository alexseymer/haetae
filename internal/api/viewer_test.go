//go:build integration

package api

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/auth"
)

// TestViewerReadsAndWritesOnlyWhatADecisionAllows: a viewer reads what a
// member reads, may sign out, change the password and delete their own chat
// link, and every other write answers 403 (ADR 0004, I-04).
func TestViewerReadsAndWritesOnlyWhatADecisionAllows(t *testing.T) {
	e := newEnv(t)
	_, viewer := e.addOrgWithUser("viewer-org", "viewer@v.test", "viewer")

	if s := viewer.get("/api/hosts", nil); s != http.StatusOK {
		t.Fatalf("viewer GET /api/hosts: %d, want 200", s)
	}
	if s := viewer.get("/api/incidents", nil); s != http.StatusOK {
		t.Fatalf("viewer GET /api/incidents: %d, want 200", s)
	}

	for _, path := range []string{"/api/chat/messages", "/api/mutes"} {
		if s, _, _ := viewer.do(http.MethodPost, path, map[string]any{}); s != http.StatusForbidden {
			t.Fatalf("viewer POST %s: %d, want 403", path, s)
		}
	}

	if s, _, _ := viewer.do(http.MethodPost, "/api/password",
		map[string]string{"current": testPassword, "new": "another long test passphrase"}); s != http.StatusOK {
		t.Fatalf("viewer POST /api/password: %d, want 200", s)
	}
	if s, _, _ := viewer.do(http.MethodPost, "/api/logout", map[string]any{}); s != http.StatusOK {
		t.Fatalf("viewer POST /api/logout: %d, want 200", s)
	}
}

// TestViewerEveryWriteRouteIsRefused sweeps every write route that is not
// open to a viewer by its class and checks the viewer gets 403 from
// authenticate. The handlers would panic or write if they ran, so a 403
// here also shows they did not.
func TestViewerEveryWriteRouteIsRefused(t *testing.T) {
	e := newEnv(t)
	_, viewer := e.addOrgWithUser("sweep-org", "sweep-viewer@v.test", "viewer")
	public := map[string]bool{"POST /api/setup": true, "POST /api/login": true}
	registered := map[string]bool{}
	for _, r := range e.api.Routes() {
		registered[r] = true
	}
	for pattern, class := range writeClasses {
		// Routes listed here but not registered yet (ADR 0004 later tasks) have no handler to refuse.
		if !registered[pattern] || public[pattern] || class == classViewerOK || class == classSessionOnly {
			continue
		}
		method, path, _ := strings.Cut(pattern, " ")
		path = strings.NewReplacer("{id}", uuid.New().String(), "{cid}", "abc", "{pid}", uuid.New().String(), "{did}", uuid.New().String()).Replace(path)
		if s, _, _ := viewer.do(method, path, map[string]any{}); s != http.StatusForbidden {
			t.Errorf("viewer %s: %d, want 403", pattern, s)
		}
	}
}

// TestViewerDeletesOnlyOwnChatLink: the one viewer write that is allowed
// through the route table, the handler lets a viewer unlink only their own.
func TestViewerDeletesOnlyOwnChatLink(t *testing.T) {
	e := newEnv(t)
	org, viewer := e.addOrgWithUser("link-org", "viewer-link@v.test", "viewer")
	ctx := context.Background()
	hash, err := auth.HashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	other, err := e.st.CreateUser(ctx, org.ID, "member-link@v.test", hash, "member")
	if err != nil {
		t.Fatal(err)
	}
	me, err := e.st.UserByEmail(ctx, "viewer-link@v.test")
	if err != nil {
		t.Fatal(err)
	}
	mine, err := e.st.CreateChatAccount(ctx, org.ID, me.ID, "telegram", "1001")
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := e.st.CreateChatAccount(ctx, org.ID, other.ID, "telegram", "1002")
	if err != nil {
		t.Fatal(err)
	}

	if s, _, _ := viewer.do(http.MethodDelete, "/api/chat/accounts/"+theirs.ID.String(), map[string]any{}); s != http.StatusForbidden {
		t.Fatalf("viewer deletes another user's link: %d, want 403", s)
	}
	if s, _, _ := viewer.do(http.MethodDelete, "/api/chat/accounts/"+mine.ID.String(), map[string]any{}); s != http.StatusNoContent {
		t.Fatalf("viewer deletes own link: %d, want 204", s)
	}
}

// TestAdminCreatesViewerMemberCannot: only an administrator creates users, and
// a viewer is a valid role for them.
func TestAdminCreatesViewerMemberCannot(t *testing.T) {
	e := newEnv(t)
	_, admin := e.addOrgWithUser("create-org", "admin-create@v.test", "admin")
	_, member := e.addOrgWithUser("create-org-m", "member-create@v.test", "member")
	body := map[string]string{"email": "new-viewer@v.test", "password": testPassword, "role": "viewer"}
	if s, _, _ := admin.do(http.MethodPost, "/api/users", body); s != http.StatusCreated {
		t.Fatalf("admin creates viewer: %d, want 201", s)
	}
	if s, _, _ := member.do(http.MethodPost, "/api/users",
		map[string]string{"email": "m-made@v.test", "password": testPassword, "role": "viewer"}); s != http.StatusForbidden {
		t.Fatalf("member creates user: %d, want 403", s)
	}
}
