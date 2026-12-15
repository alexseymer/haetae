//go:build integration

package api

import (
	"bytes"
	"net/http"
	"testing"
	"time"

	"github.com/alexseymer/haetae/internal/audit"
)

// createdToken is the response of POST /api/tokens.
type createdToken struct {
	Token     string `json:"token"`
	ID        string `json:"id"`
	Name      string `json:"name"`
	Scope     string `json:"scope"`
	ExpiresAt string `json:"expiresAt"`
}

func TestTokenCreateListRevoke(t *testing.T) {
	e := newEnv(t)
	org, admin := e.addOrgWithUser("Acme", "admin@acme.test", "admin")

	var made createdToken
	if s := admin.post("/api/tokens", map[string]any{"name": "ci", "scope": "read", "ttlDays": 7}, &made); s != http.StatusCreated {
		t.Fatalf("create token: %d", s)
	}
	if made.Token == "" || made.ID == "" || made.Scope != "read" || made.ExpiresAt == "" {
		t.Fatalf("create response incomplete: %+v", made)
	}

	tc := e.tokenClient(made.Token)
	if s := tc.get("/api/hosts", nil); s != http.StatusOK {
		t.Fatalf("GET /api/hosts with the new token: %d", s)
	}

	status, _, body := admin.do(http.MethodGet, "/api/tokens", nil)
	if status != http.StatusOK {
		t.Fatalf("list tokens: %d", status)
	}
	if bytes.Contains(body, []byte("hae_")) {
		t.Fatalf("list response contains a token value: %s", body)
	}
	if !bytes.Contains(body, []byte(made.ID)) {
		t.Fatalf("list response misses the token id: %s", body)
	}

	if s, _, _ := admin.do(http.MethodDelete, "/api/tokens/"+made.ID, map[string]any{}); s != http.StatusNoContent {
		t.Fatalf("revoke token: %d, want 204", s)
	}
	if s := tc.get("/api/hosts", nil); s != http.StatusUnauthorized {
		t.Fatalf("revoked token: %d, want 401", s)
	}
	if s, _, _ := admin.do(http.MethodDelete, "/api/tokens/"+made.ID, map[string]any{}); s != http.StatusNotFound {
		t.Fatalf("revoke twice: %d, want 404", s)
	}

	creates := findAudit(t, e.st, org.ID, audit.ActionTokenCreate)
	revokes := findAudit(t, e.st, org.ID, audit.ActionTokenRevoke)
	if len(creates) != 1 || len(revokes) != 1 {
		t.Fatalf("audit rows: %d create, %d revoke; want 1 each", len(creates), len(revokes))
	}
	for _, row := range append(creates, revokes...) {
		if bytes.Contains(row.Detail, []byte("hae_")) {
			t.Fatalf("audit detail contains a token: %s", row.Detail)
		}
		if row.Trigger != audit.TriggerUI {
			t.Fatalf("audit trigger %q, want ui", row.Trigger)
		}
	}
}

func TestTokenEndpointsRefuseTokensAndMembers(t *testing.T) {
	e := newEnv(t)
	_, admin := e.addOrgWithUser("Acme", "admin@acme.test", "admin")
	_, member := e.addOrgWithUser("Beta", "member@beta.test", "member")
	adminTok, _ := e.newToken("admin@acme.test", "admin", time.Hour)
	readTok, _ := e.newToken("admin@acme.test", "read", time.Hour)
	var victim createdToken
	if s := e.tokenClient(adminTok).post("/api/tokens", map[string]any{"name": "x", "scope": "read"}, &victim); s != http.StatusForbidden {
		t.Fatalf("admin token creates a token: %d, want 403", s)
	}
	if s := admin.post("/api/tokens", map[string]any{"name": "victim", "scope": "read"}, &victim); s != http.StatusCreated {
		t.Fatalf("session creates a token: %d", s)
	}
	if s, _, _ := e.tokenClient(adminTok).do(http.MethodDelete, "/api/tokens/"+victim.ID, map[string]any{}); s != http.StatusForbidden {
		t.Fatalf("admin token revokes a token: %d, want 403", s)
	}
	if s := e.tokenClient(adminTok).get("/api/tokens", nil); s != http.StatusForbidden {
		t.Fatalf("admin token lists tokens: %d, want 403", s)
	}
	if s := e.tokenClient(readTok).get("/api/tokens", nil); s != http.StatusForbidden {
		t.Fatalf("read token lists tokens: %d, want 403", s)
	}
	if s := member.post("/api/tokens", map[string]any{"name": "x", "scope": "read"}, nil); s != http.StatusForbidden {
		t.Fatalf("member creates a token: %d, want 403", s)
	}
	if s := member.get("/api/tokens", nil); s != http.StatusForbidden {
		t.Fatalf("member lists tokens: %d, want 403", s)
	}
}

func TestTokenCreateValidation(t *testing.T) {
	e := newEnv(t)
	_, admin := e.addOrgWithUser("Acme", "admin@acme.test", "admin")
	bad := []map[string]any{
		{"name": "", "scope": "read"},
		{"name": "   ", "scope": "read"},
		{"name": string(bytes.Repeat([]byte("n"), 65)), "scope": "read"},
		{"name": "x", "scope": "owner"},
		{"name": "x", "scope": "read", "ttlDays": 91},
		{"name": "x", "scope": "read", "ttlDays": -1},
	}
	for _, in := range bad {
		if s := admin.post("/api/tokens", in, nil); s != http.StatusBadRequest {
			t.Fatalf("create %v: %d, want 400", in, s)
		}
	}
}
