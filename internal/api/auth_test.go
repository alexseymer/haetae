//go:build integration

package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/audit"
	"github.com/alexseymer/haetae/internal/auth"
	"github.com/alexseymer/haetae/internal/deploys"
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

// findAudit returns an organisation's audit rows of one action kind.
func findAudit(t *testing.T, st *store.Store, orgID uuid.UUID, kind string) []store.AuditLog {
	t.Helper()
	rows, err := st.ListAuditLogs(context.Background(), orgID, store.AuditFilter{ActionKind: kind, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// TestBearerAuditTriggerFollowsCredential: the same two routes, a user created
// and a deploy started, write trigger api for a token and ui for a session.
func TestBearerAuditTriggerFollowsCredential(t *testing.T) {
	tokFx := newProjectsFixture(t, true)
	if svc := tokFx.e.api.cfg.Deploys; svc.Audit == nil {
		svc.Audit = tokFx.e.st
	}
	plain, _ := tokFx.e.newToken("admin@proj.test", "admin", time.Hour)
	tc := tokFx.e.tokenClient(plain)
	if s := tc.post("/api/users", map[string]string{"email": "made-by-token@proj.test", "password": testPassword, "role": "member"}, nil); s != http.StatusCreated {
		t.Fatalf("token creates a user: %d", s)
	}
	pid := tokFx.createProject(t, "")["id"].(string)
	if s := tc.post("/api/projects/"+pid+"/deploy", map[string]any{}, nil); s != http.StatusAccepted {
		t.Fatalf("token starts a deploy: %d", s)
	}

	sesFx := newProjectsFixture(t, true)
	if svc := sesFx.e.api.cfg.Deploys; svc.Audit == nil {
		svc.Audit = sesFx.e.st
	}
	if s := sesFx.admin.post("/api/users", map[string]string{"email": "made-by-session@proj.test", "password": testPassword, "role": "member"}, nil); s != http.StatusCreated {
		t.Fatalf("session creates a user: %d", s)
	}
	spid := sesFx.createProject(t, "")["id"].(string)
	if s := sesFx.admin.post("/api/projects/"+spid+"/deploy", map[string]any{}, nil); s != http.StatusAccepted {
		t.Fatalf("session starts a deploy: %d", s)
	}

	for _, kind := range []string{audit.ActionUserCreate, audit.ActionDeploy} {
		for _, c := range []struct {
			fx   *projectsFixture
			want string
		}{{tokFx, audit.TriggerAPI}, {sesFx, audit.TriggerUI}} {
			rows := findAudit(t, c.fx.e.st, c.fx.org.ID, kind)
			if len(rows) == 0 {
				t.Fatalf("no %s audit row", kind)
			}
			for _, r := range rows {
				if r.Trigger != c.want {
					t.Fatalf("%s audit trigger %q, want %q", kind, r.Trigger, c.want)
				}
			}
		}
	}
}

// TestRecheckTokenFollowsTheCreator: a token is refused at the moment of a
// command when its creator is disabled, demoted (for scope admin) or the
// token is revoked. A cookie session is refused when its user is disabled
// or no longer an administrator.
func TestRecheckTokenFollowsTheCreator(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name    string
		scope   string
		change  func(e *env, orgID uuid.UUID, tok store.APIToken)
		wantErr bool
	}{
		{"untouched admin token", "admin", func(*env, uuid.UUID, store.APIToken) {}, false},
		{"revoked token", "admin", func(e *env, orgID uuid.UUID, tok store.APIToken) {
			if err := e.st.RevokeAPIToken(ctx, orgID, tok.ID, time.Now()); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"disabled creator", "admin", func(e *env, _ uuid.UUID, _ store.APIToken) {
			if _, err := e.st.Pool().Exec(ctx, `UPDATE users SET disabled_at = now() WHERE email = 'admin@acme.test'`); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"demoted creator, admin scope", "admin", func(e *env, _ uuid.UUID, _ store.APIToken) {
			if _, err := e.st.Pool().Exec(ctx, `UPDATE users SET role = 'member' WHERE email = 'admin@acme.test'`); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"demoted creator, read scope still valid", "read", func(e *env, _ uuid.UUID, _ store.APIToken) {
			if _, err := e.st.Pool().Exec(ctx, `UPDATE users SET role = 'member' WHERE email = 'admin@acme.test'`); err != nil {
				t.Fatal(err)
			}
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			org, _ := e.addOrgWithUser("Acme", "admin@acme.test", "admin")
			plain, tok := e.newToken("admin@acme.test", tc.scope, time.Hour)
			p := Principal{TokenID: tok.ID, Scope: tc.scope, OrgID: org.ID, tokenHash: auth.HashToken(plain)}
			if err := e.api.recheckToken(ctx, p); err != nil {
				t.Fatalf("before the change: %v", err)
			}
			tc.change(e, org.ID, tok)
			err := e.api.recheckToken(ctx, p)
			if tc.wantErr && !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("after the change: %v, want ErrNotFound", err)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("after the change: %v, want nil", err)
			}
		})
	}
	e := newEnv(t)
	org, _ := e.addOrgWithUser("Acme", "session@acme.test", "admin")
	u, err := e.st.UserByEmail(ctx, "session@acme.test")
	if err != nil {
		t.Fatal(err)
	}
	session := Principal{UserID: u.ID, OrgID: org.ID, Role: "admin"}
	if err := e.api.recheckToken(ctx, session); err != nil {
		t.Fatalf("admin session: %v", err)
	}
	if _, err := e.st.Pool().Exec(ctx, `UPDATE users SET role = 'member' WHERE id = $1`, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.api.recheckToken(ctx, session); !errors.Is(err, errSessionNoLongerValid) {
		t.Fatalf("demoted session: %v, want session no longer valid", err)
	}
	if _, err := e.st.Pool().Exec(ctx, `UPDATE users SET role = 'admin', disabled_at = now() WHERE id = $1`, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.api.recheckToken(ctx, session); !errors.Is(err, errSessionNoLongerValid) {
		t.Fatalf("disabled session: %v, want session no longer valid", err)
	}
}

// hookSender runs beforeConnected once, the first time the force scan asks
// whether the host is connected. That is after authenticate and before the
// handler's recheck, so it models a creator disabled in between.
type hookSender struct {
	fakeAPISender
	beforeConnected func()
}

func (h *hookSender) Connected(id uuid.UUID) bool {
	if f := h.beforeConnected; f != nil {
		h.beforeConnected = nil
		f()
	}
	return h.fakeAPISender.Connected(id)
}

// TestForceScanRechecksTheTokenBeforeSending: a creator disabled after
// authenticate gets a 401 and no command goes to the agent.
func TestForceScanRechecksTheTokenBeforeSending(t *testing.T) {
	ctx := context.Background()
	hs := &hookSender{fakeAPISender: fakeAPISender{connected: true}}
	e := newEnv(t, func(c *Config) {
		c.Sender = hs
		c.Deploys = &deploys.Service{Sender: hs}
	})
	org, _ := e.addOrgWithUser("Acme", "admin@acme.test", "admin")
	host := e.addHost(org.ID, "scan-host")
	if err := e.st.ReplaceContainers(ctx, org.ID, host.ID, []store.Container{
		{ContainerID: "ctr1", Name: "web", Image: "nginx:1", State: "running"},
		{ContainerID: "ctr2", Name: "db", Image: "postgres:16", State: "running"},
	}, true); err != nil {
		t.Fatal(err)
	}
	plain, _ := e.newToken("admin@acme.test", "admin", time.Hour)
	tc := e.tokenClient(plain)

	// Control: with the creator still active, the scan is sent.
	if s := tc.post("/api/hosts/"+host.ID.String()+"/containers/ctr2/scan", map[string]any{}, nil); s != http.StatusAccepted {
		t.Fatalf("control scan: %d", s)
	}
	hs.cmds = nil

	hs.beforeConnected = func() {
		if _, err := e.st.Pool().Exec(ctx, `UPDATE users SET disabled_at = now() WHERE email = 'admin@acme.test'`); err != nil {
			t.Fatal(err)
		}
	}
	if s := tc.post("/api/hosts/"+host.ID.String()+"/containers/ctr1/scan", map[string]any{}, nil); s != http.StatusUnauthorized {
		t.Fatalf("scan after the creator was disabled: %d, want 401", s)
	}
	if len(hs.cmds) != 0 {
		t.Fatalf("%d command(s) reached the agent after the creator was disabled", len(hs.cmds))
	}
}

// TestTouchTokenRemembersOnlySuccessfulWrites: a failed write is not
// remembered (the next request tries again) and old entries are dropped.
func TestTouchTokenRemembersOnlySuccessfulWrites(t *testing.T) {
	e := newEnv(t)
	org, _ := e.addOrgWithUser("Acme", "admin@acme.test", "admin")
	_, tok := e.newToken("admin@acme.test", "read", time.Hour)
	ctx := context.Background()
	now := time.Now()

	e.api.tokenTouched[uuid.New()] = now.Add(-time.Hour) // stale: must be dropped by the next touch
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	e.api.touchToken(cancelled, org.ID, tok.ID, now)
	if _, ok := e.api.tokenTouched[tok.ID]; ok {
		t.Fatal("a failed touch was remembered")
	}
	if len(e.api.tokenTouched) != 0 {
		t.Fatalf("stale entry kept after a touch: %d entries", len(e.api.tokenTouched))
	}

	e.api.touchToken(ctx, org.ID, tok.ID, now)
	if got, ok := e.api.tokenTouched[tok.ID]; !ok || !got.Equal(now) {
		t.Fatalf("successful touch not remembered: %v %v", got, ok)
	}
}

// TestBearerStoreErrorCountsAgainstAddress: a store failure answers 503, and
// it counts against the client address, so repeated failures end in 429.
func TestBearerStoreErrorCountsAgainstAddress(t *testing.T) {
	e := newEnv(t)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 40; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/hosts", nil).WithContext(cancelled)
		req.Header.Set("Authorization", "Bearer hae_"+strings.Repeat("x", 20))
		rec := httptest.NewRecorder()
		if _, ok := e.api.bearerPrincipal(rec, req); ok || rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("attempt %d: ok=%v status %d, want 503", i, ok, rec.Code)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/api/hosts", nil)
	req.Header.Set("Authorization", "Bearer hae_"+strings.Repeat("x", 20))
	rec := httptest.NewRecorder()
	if _, ok := e.api.bearerPrincipal(rec, req); ok || rec.Code != http.StatusTooManyRequests {
		t.Fatalf("after 40 store failures: status %d, want 429", rec.Code)
	}
}

// TestPasswordChangeEndsEverySession: the change keeps only the session that
// made it, and with no session to keep (an empty hash) it ends them all.
func TestPasswordChangeEndsEverySession(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	org, first := e.addOrgWithUser("Acme", "admin@acme.test", "admin")
	second := e.newClient()
	if s := second.post("/api/login", map[string]string{"email": "admin@acme.test", "password": testPassword}, nil); s != http.StatusOK {
		t.Fatalf("second login: %d", s)
	}
	if s := first.get("/api/me", nil); s != http.StatusOK {
		t.Fatalf("first session before: %d", s)
	}

	if s := first.post("/api/password", map[string]string{"current": testPassword, "new": "another long passphrase"}, nil); s != http.StatusOK {
		t.Fatalf("password change: %d", s)
	}
	if s := first.get("/api/me", nil); s != http.StatusOK {
		t.Fatalf("the session that changed the password: %d, want 200", s)
	}
	if s := second.get("/api/me", nil); s != http.StatusUnauthorized {
		t.Fatalf("the other session after the change: %d, want 401", s)
	}

	third := e.newClient()
	if s := third.post("/api/login", map[string]string{"email": "admin@acme.test", "password": "another long passphrase"}, nil); s != http.StatusOK {
		t.Fatalf("third login: %d", s)
	}
	u, err := e.st.UserByEmail(ctx, "admin@acme.test")
	if err != nil {
		t.Fatal(err)
	}
	hash, err := auth.HashPassword("a third long passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.ChangePassword(ctx, org.ID, u.ID, hash, nil); err != nil {
		t.Fatal(err)
	}
	if s := first.get("/api/me", nil); s != http.StatusUnauthorized {
		t.Fatalf("empty keep: session kept: %d, want 401", s)
	}
	if s := third.get("/api/me", nil); s != http.StatusUnauthorized {
		t.Fatalf("empty keep: session kept: %d, want 401", s)
	}
}
