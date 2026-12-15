//go:build integration

package api

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/alexseymer/haetae/internal/store"
)

// bearerTransport adds one Authorization header to every request.
type bearerTransport struct {
	base  http.RoundTripper
	value string
}

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	r2.Header.Set("Authorization", b.value)
	return b.base.RoundTrip(r2)
}

func bearerTransportFor(base http.RoundTripper, value string) http.RoundTripper {
	return bearerTransport{base: base, value: value}
}

// newToken issues a token for the user with that email, expiring after life.
func (e *env) newToken(email, scope string, life time.Duration) (string, store.APIToken) {
	e.t.Helper()
	ctx := context.Background()
	u, err := e.st.UserByEmail(ctx, email)
	if err != nil {
		e.t.Fatal(err)
	}
	plain, tok, err := e.st.CreateAPIToken(ctx, u.OrgID, u.ID, "test "+scope, scope, time.Now().Add(life))
	if err != nil {
		e.t.Fatal(err)
	}
	return plain, tok
}

// rawRequest sends a request built by hand, to test what the client helpers
// would not send (for example a missing CSRF header).
func (e *env) rawRequest(method, path string, headers map[string]string, body string) (int, []byte) {
	e.t.Helper()
	req, err := http.NewRequest(method, e.ts.URL+path, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func TestBearerReadTokenReadsButCannotWrite(t *testing.T) {
	e := newEnv(t)
	e.addOrgWithUser("Acme", "admin@acme.test", "admin")
	plain, _ := e.newToken("admin@acme.test", "read", time.Hour)
	tc := e.tokenClient(plain)

	if s := tc.get("/api/hosts", nil); s != http.StatusOK {
		t.Fatalf("GET /api/hosts with read token: %d", s)
	}
	if s := tc.post("/api/hosts/enrollment", map[string]string{"name": "web1"}, nil); s != http.StatusForbidden {
		t.Fatalf("POST /api/hosts/enrollment with read token: %d, want 403", s)
	}
}

func TestBearerAdminTokenWritesAndIsRefusedOnSessionOnlyRoutes(t *testing.T) {
	e := newEnv(t)
	e.addOrgWithUser("Acme", "admin@acme.test", "admin")
	plain, _ := e.newToken("admin@acme.test", "admin", time.Hour)
	tc := e.tokenClient(plain)

	if s := tc.post("/api/hosts/enrollment", map[string]string{"name": "web1"}, nil); s != http.StatusCreated {
		t.Fatalf("POST /api/hosts/enrollment with admin token: %d, want 201", s)
	}

	// The CSRF rule still applies to bearer requests: no X-Haetae-Request, no entry.
	status, _ := e.rawRequest(http.MethodPost, "/api/hosts/enrollment",
		map[string]string{"Authorization": "Bearer " + plain, "Content-Type": "application/json"},
		`{"name":"web2"}`)
	if status != http.StatusForbidden {
		t.Fatalf("bearer POST without X-Haetae-Request: %d, want 403", status)
	}

	// Session-only routes refuse every token, administrator scope included.
	if s := tc.post("/api/password", map[string]string{"current": testPassword, "new": "another long passphrase"}, nil); s != http.StatusForbidden {
		t.Fatalf("POST /api/password with admin token: %d, want 403", s)
	}
	if s := tc.post("/api/logout", map[string]string{}, nil); s != http.StatusForbidden {
		t.Fatalf("POST /api/logout with admin token: %d, want 403", s)
	}
}

func TestBearerTokenUsageIsRecorded(t *testing.T) {
	e := newEnv(t)
	org, _ := e.addOrgWithUser("Acme", "admin@acme.test", "admin")
	plain, _ := e.newToken("admin@acme.test", "read", time.Hour)
	if s := e.tokenClient(plain).get("/api/hosts", nil); s != http.StatusOK {
		t.Fatalf("GET with read token: %d", s)
	}
	toks, err := e.st.ListAPITokens(context.Background(), org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(toks) != 1 || toks[0].LastUsedAt == nil {
		t.Fatalf("last_used_at not recorded: %+v", toks)
	}
}

func TestBearerBadTokensAreAll401(t *testing.T) {
	e := newEnv(t)
	org, _ := e.addOrgWithUser("Acme", "admin@acme.test", "admin")
	ctx := context.Background()
	good, _ := e.newToken("admin@acme.test", "read", time.Hour)
	if s := e.tokenClient(good).get("/api/hosts", nil); s != http.StatusOK {
		t.Fatalf("control: valid read token: %d", s)
	}

	// Expired: issued now, judged two hours later.
	skew := time.Duration(0)
	e2 := newEnv(t, func(c *Config) {
		c.Now = func() time.Time { return time.Now().Add(skew) }
	})
	e2.addOrgWithUser("Beta", "owner@beta.test", "admin")
	expired, _ := e2.newToken("owner@beta.test", "read", time.Hour)
	skew = 2 * time.Hour

	// Revoked.
	revokedPlain, revokedTok := e.newToken("admin@acme.test", "read", time.Hour)
	if err := e.st.RevokeAPIToken(ctx, org.ID, revokedTok.ID, time.Now()); err != nil {
		t.Fatal(err)
	}

	// Disabled creator.
	disabledPlain, _ := e.newToken("admin@acme.test", "read", time.Hour)
	if _, err := e.st.Pool().Exec(ctx, `UPDATE users SET disabled_at = now() WHERE email = 'admin@acme.test'`); err != nil {
		t.Fatal(err)
	}

	for name, value := range map[string]string{
		"garbage token":    "Bearer hae_" + strings.Repeat("x", 20),
		"expired":          "Bearer " + expired,
		"revoked":          "Bearer " + revokedPlain,
		"disabled creator": "Bearer " + disabledPlain,
		"no token":         "Bearer ",
		"no prefix":        "Bearer abcdefghijklmnopqrstuvwxyz",
		"basic scheme":     "Basic dXNlcjpwYXNz",
		"too long":         "Bearer hae_" + strings.Repeat("x", 130),
	} {
		t.Run(name, func(t *testing.T) {
			status, body := e.rawRequest(http.MethodGet, "/api/hosts", map[string]string{"Authorization": value}, "")
			if status != http.StatusUnauthorized {
				t.Fatalf("status %d, want 401 (%s)", status, body)
			}
			if strings.Contains(string(body), "admin@acme.test") || strings.Contains(string(body), org.Name) {
				t.Fatalf("401 names the user or organisation: %s", body)
			}
		})
	}
	if s := e2.tokenClient(expired).get("/api/hosts", nil); s != http.StatusUnauthorized {
		t.Fatalf("expired token: %d", s)
	}
}

func TestBearerHeaderOverridesCookie(t *testing.T) {
	e := newEnv(t)
	_, c := e.addOrgWithUser("Acme", "admin@acme.test", "admin")
	if s := c.get("/api/hosts", nil); s != http.StatusOK {
		t.Fatalf("cookie GET: %d", s)
	}
	// Same client, cookie jar intact, but a bad bearer header: 401, no cookie fallback.
	c.hc.Transport = bearerTransportFor(http.DefaultTransport, "Bearer hae_bogus")
	if s := c.get("/api/hosts", nil); s != http.StatusUnauthorized {
		t.Fatalf("bad bearer with valid cookie: %d, want 401", s)
	}
}

func TestBearerDemotedCreatorLosesAdminScopeOnly(t *testing.T) {
	e := newEnv(t)
	e.addOrgWithUser("Acme", "admin@acme.test", "admin")
	ctx := context.Background()
	adminPlain, _ := e.newToken("admin@acme.test", "admin", time.Hour)
	readPlain, _ := e.newToken("admin@acme.test", "read", time.Hour)
	if _, err := e.st.Pool().Exec(ctx, `UPDATE users SET role = 'member' WHERE email = 'admin@acme.test'`); err != nil {
		t.Fatal(err)
	}
	if s := e.tokenClient(adminPlain).post("/api/hosts/enrollment", map[string]string{"name": "web1"}, nil); s != http.StatusUnauthorized {
		t.Fatalf("admin token of a demoted creator: %d, want 401", s)
	}
	if s := e.tokenClient(readPlain).get("/api/hosts", nil); s != http.StatusOK {
		t.Fatalf("read token of a demoted creator: %d, want 200", s)
	}
}

func TestBearerFailuresAreRateLimited(t *testing.T) {
	e := newEnv(t)
	e.addOrgWithUser("Acme", "admin@acme.test", "admin")
	for i := 0; i < 40; i++ {
		if s, _ := e.rawRequest(http.MethodGet, "/api/hosts", map[string]string{"Authorization": "Bearer hae_nope"}, ""); s != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d, want 401", i, s)
		}
	}
	if s, _ := e.rawRequest(http.MethodGet, "/api/hosts", map[string]string{"Authorization": "Bearer hae_nope"}, ""); s != http.StatusTooManyRequests {
		t.Fatalf("attempt 41: %d, want 429", s)
	}
}
