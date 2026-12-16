package api

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// tokenPrincipal returns the principal an API token request gets in the context.
func tokenPrincipal(r *http.Request, scope string) *http.Request {
	p := Principal{TokenID: uuid.New(), Scope: scope, Role: "admin", tokenHash: []byte("hash")}
	return r.WithContext(context.WithValue(r.Context(), ctxKey{}, p))
}

// TestSessionOnlyHandlersRefuseTokens checks the handlers themselves, not only
// writeAllowed: sign-out and password change answer 403 to a token before they
// touch the store (ADR 0004). The API has no store here, so a handler that
// got past its check would panic.
func TestSessionOnlyHandlersRefuseTokens(t *testing.T) {
	a := New(Config{SetupCode: "setup-code-123456", InsecureCookies: true})

	logout := tokenPrincipal(httptest.NewRequest(http.MethodPost, "/api/logout", nil), "admin")
	rec := httptest.NewRecorder()
	a.handleLogout(rec, logout)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("logout with token: %d, want 403", rec.Code)
	}

	pw := tokenPrincipal(httptest.NewRequest(http.MethodPost, "/api/password",
		strings.NewReader(`{"current":"x","new":"y"}`)), "admin")
	rec = httptest.NewRecorder()
	a.handlePassword(rec, pw)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("password with token: %d, want 403", rec.Code)
	}
}

// TestAuditTriggerFollowsCredential: a token's writes are recorded as api, a
// browser session's as ui, whatever the route.
func TestAuditTriggerFollowsCredential(t *testing.T) {
	if got := auditTrigger(Principal{UserID: uuid.New(), Role: "admin"}); got != "ui" {
		t.Fatalf("session trigger %q, want ui", got)
	}
	if got := auditTrigger(Principal{TokenID: uuid.New(), Scope: "admin", Role: "admin"}); got != "api" {
		t.Fatalf("token trigger %q, want api", got)
	}
}

// countRouteCalls counts the a.route( calls in the package's non-test files.
func countRouteCalls(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	n := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "route" {
				return true
			}
			if recv, ok := sel.X.(*ast.Ident); ok && recv.Name == "a" {
				n++
			}
			return true
		})
	}
	return n
}

func TestRoutesListsEveryPattern(t *testing.T) {
	a := New(Config{SetupCode: "setup-code-123456", InsecureCookies: true})
	a.Handler()
	routes := a.Routes()

	if want := countRouteCalls(t); len(routes) != want {
		t.Fatalf("Routes() has %d patterns, want %d (one per a.route call)", len(routes), want)
	}
	for _, p := range []string{"GET /api/hosts", "POST /api/login", "/api/"} {
		found := false
		for _, r := range routes {
			if r == p {
				found = true
			}
		}
		if !found {
			t.Errorf("Routes() is missing %q", p)
		}
	}
}

// TestEveryWriteRouteHasAClass fails when a registered non-GET route is in no
// write class: a new write route cannot ship unclassified (ADR 0004). The
// catch-all "/api/" has no method and answers 404 before any handler runs,
// so it is the one exemption.
func TestEveryWriteRouteHasAClass(t *testing.T) {
	a := New(Config{SetupCode: "setup-code-123456", InsecureCookies: true})
	a.Handler()
	for _, r := range a.Routes() {
		method, _, hasMethod := strings.Cut(r, " ")
		if !hasMethod {
			if r != "/api/" {
				t.Errorf("%q has no method and is not the 404 catch-all", r)
			}
			continue
		}
		if method == http.MethodGet {
			continue
		}
		if _, ok := writeClasses[r]; !ok {
			t.Errorf("write route %q is in no class; add it to writeClasses", r)
		}
	}
}

func TestWriteAllowed(t *testing.T) {
	session := func(role string) Principal { return Principal{UserID: uuid.New(), Role: role} }
	token := func(scope string) Principal { return Principal{TokenID: uuid.New(), Scope: scope, Role: "admin"} }
	const (
		users     = "POST /api/users"         // admin class
		member    = "POST /api/chat/messages" // member class
		viewerOK  = "DELETE /api/chat/accounts/{id}"
		sessOnly  = "POST /api/password"
		tokenMgmt = "POST /api/tokens" // administrator session only (I-03)
		tokenDel  = "DELETE /api/tokens/{id}"
		unknown   = "POST /api/not-a-route"
	)
	cases := []struct {
		name    string
		p       Principal
		method  string
		pattern string
		want    bool
	}{
		{"viewer reads", session("viewer"), http.MethodGet, users, true},
		{"viewer head", session("viewer"), http.MethodHead, users, true},
		{"viewer admin route", session("viewer"), http.MethodPost, users, false},
		{"viewer member route", session("viewer"), http.MethodPost, member, false},
		{"viewer viewer-ok", session("viewer"), http.MethodDelete, viewerOK, true},
		{"viewer session-only", session("viewer"), http.MethodPost, sessOnly, true},
		{"member member route", session("member"), http.MethodPost, member, true},
		{"member admin route", session("member"), http.MethodPost, users, false},
		{"admin admin route", session("admin"), http.MethodPost, users, true},
		{"admin session-only", session("admin"), http.MethodPost, sessOnly, true},
		{"unknown role refused", session("owner"), http.MethodPost, member, false},
		{"unclassified pattern refused", session("admin"), http.MethodPost, unknown, false},
		{"read token reads", token("read"), http.MethodGet, users, true},
		{"read token member route", token("read"), http.MethodPost, member, false},
		{"read token admin route", token("read"), http.MethodPost, users, false},
		{"restart token restart route", token("restart"), http.MethodPost, "POST /api/hosts/{id}/containers/{cid}/restart", true},
		{"admin session restart route", session("admin"), http.MethodPost, "POST /api/hosts/{id}/containers/{cid}/restart", true},
		{"member session restart route", session("member"), http.MethodPost, "POST /api/hosts/{id}/containers/{cid}/restart", false},
		{"viewer session restart route", session("viewer"), http.MethodPost, "POST /api/hosts/{id}/containers/{cid}/restart", false},
		{"read token restart route", token("read"), http.MethodPost, "POST /api/hosts/{id}/containers/{cid}/restart", false},
		{"update token restart route", token("update"), http.MethodPost, "POST /api/hosts/{id}/containers/{cid}/restart", false},
		{"admin token restart route", token("admin"), http.MethodPost, "POST /api/hosts/{id}/containers/{cid}/restart", true},
		{"restart token member route", token("restart"), http.MethodPost, member, false},
		{"restart token admin route", token("restart"), http.MethodPost, users, false},
		{"update token admin route", token("update"), http.MethodPost, users, false},
		{"update token member route", token("update"), http.MethodPost, member, false},
		{"admin token member route", token("admin"), http.MethodPost, member, true},
		{"admin token admin route", token("admin"), http.MethodPost, users, true},
		{"admin token viewer-ok route", token("admin"), http.MethodDelete, viewerOK, true},
		{"admin token session-only", token("admin"), http.MethodPost, sessOnly, false},
		{"admin token tokens endpoint", token("admin"), http.MethodPost, tokenMgmt, false},
		{"admin token revoke endpoint", token("admin"), http.MethodDelete, tokenDel, false},
		{"admin token unknown pattern", token("admin"), http.MethodPost, unknown, false},
		{"admin session tokens endpoint", session("admin"), http.MethodPost, tokenMgmt, true},
		{"admin session revoke endpoint", session("admin"), http.MethodDelete, tokenDel, true},
		{"member session tokens endpoint", session("member"), http.MethodPost, tokenMgmt, false},
		{"member session revoke endpoint", session("member"), http.MethodDelete, tokenDel, false},
		{"viewer session tokens endpoint", session("viewer"), http.MethodPost, tokenMgmt, false},
		{"viewer session revoke endpoint", session("viewer"), http.MethodDelete, tokenDel, false},
		{"read token tokens endpoint", token("read"), http.MethodPost, tokenMgmt, false},
		{"restart token revoke endpoint", token("restart"), http.MethodDelete, tokenDel, false},
		{"update token tokens endpoint", token("update"), http.MethodPost, tokenMgmt, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := writeAllowed(tc.p, tc.method, tc.pattern); got != tc.want {
				t.Fatalf("writeAllowed(%s %s) = %v, want %v", tc.method, tc.pattern, got, tc.want)
			}
		})
	}
}

// TestWriteAllowedNamesEveryAdminClass checks the session classes that used to
// share a default, and that a class with no case is refused.
func TestWriteAllowedNamesEveryAdminClass(t *testing.T) {
	const pattern = "POST /api/write-allowed-class-probe"
	session := func(role string) Principal { return Principal{UserID: uuid.New(), Role: role} }
	token := func(scope string) Principal { return Principal{TokenID: uuid.New(), Scope: scope, Role: "admin"} }
	t.Cleanup(func() { delete(writeClasses, pattern) })

	writeClasses[pattern] = classUpdate
	if !writeAllowed(session("admin"), http.MethodPost, pattern) {
		t.Fatal("administrator refused classUpdate")
	}
	if writeAllowed(session("member"), http.MethodPost, pattern) || writeAllowed(session("viewer"), http.MethodPost, pattern) {
		t.Fatal("non-administrator allowed classUpdate")
	}
	if !writeAllowed(token("update"), http.MethodPost, pattern) || !writeAllowed(token("admin"), http.MethodPost, pattern) {
		t.Fatal("update or admin token refused classUpdate")
	}
	if writeAllowed(token("restart"), http.MethodPost, pattern) {
		t.Fatal("restart token allowed classUpdate")
	}

	writeClasses[pattern] = writeClass(0)
	if writeAllowed(session("admin"), http.MethodPost, pattern) {
		t.Fatal("unknown class allowed an administrator")
	}
}
