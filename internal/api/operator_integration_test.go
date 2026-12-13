//go:build integration

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"

	"github.com/google/uuid"
)

type fakeOperatorSettings struct {
	mu  sync.Mutex
	val OperatorSettingsValue
	err error

	tests      int
	noProvider bool
}

func (f *fakeOperatorSettings) GetSettings(context.Context, uuid.UUID) (OperatorSettingsValue, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.val, f.err
}
func (f *fakeOperatorSettings) SetSettings(_ context.Context, _ uuid.UUID, v OperatorSettingsValue) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.val = v
	return nil
}
func (f *fakeOperatorSettings) UsageToday(context.Context, uuid.UUID) (OperatorUsage, error) {
	return OperatorUsage{InputTokens: 12, OutputTokens: 3}, nil
}
func (f *fakeOperatorSettings) ProviderInfo() OperatorProvider {
	return OperatorProvider{Configured: true, Name: "anthropic", Local: false}
}
func (f *fakeOperatorSettings) TestProvider(context.Context, uuid.UUID) (OperatorTestResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tests++
	if f.noProvider {
		return OperatorTestResult{}, ErrOperatorNotConfigured
	}
	return OperatorTestResult{OK: true, LatencyMS: 12, Provider: "openai", Model: "vendor/m", ToolCalling: "supported"}, nil
}
func (f *fakeOperatorSettings) Available(context.Context, uuid.UUID) (bool, string) {
	return false, "turned off"
}

type fakePusher struct {
	mu   sync.Mutex
	orgs []uuid.UUID
}

func (f *fakePusher) PushPolicy(id uuid.UUID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.orgs = append(f.orgs, id)
}

func TestOperatorSettingsAPI(t *testing.T) {
	fs := &fakeOperatorSettings{val: OperatorSettingsValue{Autonomy: "report", DailyTokenCap: 200000, AIDigestEnabled: true}}
	fp := &fakePusher{}
	e := newEnv(t, func(c *Config) { c.OperatorSettings = fs; c.PolicyPusher = fp })
	org, admin := e.addOrgWithUser("op", "admin@op.test", "admin")
	_, member := e.addOrgWithUser("op2", "member@op.test", "member")
	anon := e.newClient()

	if s := anon.get("/api/settings/operator", nil); s != http.StatusUnauthorized {
		t.Fatalf("anon GET: %d", s)
	}
	if s, _, _ := anon.do(http.MethodPut, "/api/settings/operator", map[string]any{}); s != http.StatusUnauthorized {
		t.Fatalf("anon PUT: %d", s)
	}

	var got map[string]any
	if s := member.get("/api/settings/operator", &got); s != http.StatusOK {
		t.Fatalf("member GET: %d", s)
	}
	if got["autonomy"] != "report" || got["available"] != false || got["reason"] != "turned off" || got["aiDigestEnabled"] != true {
		t.Fatalf("GET body: %v", got)
	}
	prov := got["provider"].(map[string]any)
	use := got["usageToday"].(map[string]any)
	if prov["name"] != "anthropic" || prov["configured"] != true || prov["local"] != false || use["inputTokens"] != float64(12) {
		t.Fatalf("provider/usage: %v %v", prov, use)
	}

	body := map[string]any{"aiEnabled": true, "autonomy": "suggest", "dailyTokenCap": 1000, "aiDigestEnabled": true}
	if s, _, _ := member.do(http.MethodPut, "/api/settings/operator", body); s != http.StatusForbidden {
		t.Fatalf("member PUT: %d", s)
	}
	for name, bad := range map[string]map[string]any{
		"autonomy":   {"aiEnabled": true, "autonomy": "root", "dailyTokenCap": 1, "aiDigestEnabled": true},
		"cap low":    {"aiEnabled": true, "autonomy": "act", "dailyTokenCap": -1, "aiDigestEnabled": true},
		"cap high":   {"aiEnabled": true, "autonomy": "act", "dailyTokenCap": 50_000_001, "aiDigestEnabled": true},
		"missing":    {"autonomy": "act"},
		"no digest":  {"aiEnabled": true, "autonomy": "act", "dailyTokenCap": 1},
		"wrong type": {"aiEnabled": "yes", "autonomy": "act", "dailyTokenCap": 1, "aiDigestEnabled": true},
	} {
		if s, _, _ := admin.do(http.MethodPut, "/api/settings/operator", bad); s != http.StatusBadRequest {
			t.Fatalf("%s: %d", name, s)
		}
	}
	if len(fp.orgs) != 0 || fs.val.Autonomy != "report" {
		t.Fatal("rejected requests changed state")
	}

	// CSRF header is required on writes.
	resp, err := admin.hc.Do(mustReq(t, e.ts.URL+"/api/settings/operator"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("no CSRF header: %d", resp.StatusCode)
	}

	if s, _, _ := admin.do(http.MethodPut, "/api/settings/operator", body); s != http.StatusOK {
		t.Fatalf("admin PUT: %d", s)
	}
	if fs.val != (OperatorSettingsValue{AIEnabled: true, Autonomy: "suggest", DailyTokenCap: 1000, AIDigestEnabled: true}) {
		t.Fatalf("stored %+v", fs.val)
	}
	if len(fp.orgs) != 1 || fp.orgs[0] != org.ID {
		t.Fatalf("pushes %v", fp.orgs)
	}
	// Same autonomy again, other fields changed: no push.
	body["dailyTokenCap"] = 5
	if s, _, _ := admin.do(http.MethodPut, "/api/settings/operator", body); s != http.StatusOK {
		t.Fatal(s)
	}
	if len(fp.orgs) != 1 {
		t.Fatalf("pushed without an autonomy change: %v", fp.orgs)
	}
	body["autonomy"] = "act"
	_, _, _ = admin.do(http.MethodPut, "/api/settings/operator", body)
	if len(fp.orgs) != 2 {
		t.Fatalf("pushes %v", fp.orgs)
	}
	// Turning the AI off alone changes the effective level agents see.
	body["aiEnabled"] = false
	_, _, _ = admin.do(http.MethodPut, "/api/settings/operator", body)
	if len(fp.orgs) != 3 {
		t.Fatalf("no push when only aiEnabled changed: %v", fp.orgs)
	}

	// Digest switch: admin can turn it off; members cannot; no policy push.
	body["aiDigestEnabled"] = false
	if s, _, raw := admin.do(http.MethodPut, "/api/settings/operator", body); s != http.StatusOK {
		t.Fatalf("digest off: %d %s", s, raw)
	}
	if fs.val.AIEnabled || fs.val.AIDigestEnabled {
		t.Fatalf("stored after digest off: %+v", fs.val)
	}
	var after map[string]any
	if s := admin.get("/api/settings/operator", &after); s != http.StatusOK || after["aiDigestEnabled"] != false {
		t.Fatalf("GET after digest off: %d %v", s, after)
	}
	if len(fp.orgs) != 3 {
		t.Fatalf("digest toggle must not push policy: %v", fp.orgs)
	}
}

func mustReq(t *testing.T, url string) *http.Request {
	t.Helper()
	r, err := http.NewRequest(http.MethodPut, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestOperatorTestEndpoint(t *testing.T) {
	fs := &fakeOperatorSettings{}
	e := newEnv(t, func(c *Config) { c.OperatorSettings = fs })
	_, admin := e.addOrgWithUser("op", "admin@op.test", "admin")
	_, member := e.addOrgWithUser("op2", "member@op.test", "member")
	anon := e.newClient()
	if s, _, _ := anon.do(http.MethodPost, "/api/settings/operator/test", map[string]any{}); s != http.StatusUnauthorized {
		t.Fatalf("anon = %d", s)
	}
	if s, _, _ := member.do(http.MethodPost, "/api/settings/operator/test", map[string]any{}); s != http.StatusForbidden {
		t.Fatalf("member = %d", s)
	}
	var got OperatorTestResult
	if s, _, raw := admin.do(http.MethodPost, "/api/settings/operator/test", map[string]any{}); s != http.StatusOK {
		t.Fatalf("admin = %d", s)
	} else if err := json.Unmarshal(raw, &got); err != nil || !got.OK || got.ToolCalling != "supported" || got.Model != "vendor/m" {
		t.Fatalf("body = %s", raw)
	}
	// A second test within 5 s is refused without calling the provider.
	if s, _, _ := admin.do(http.MethodPost, "/api/settings/operator/test", map[string]any{}); s != http.StatusTooManyRequests {
		t.Fatalf("second = %d", s)
	}
	if fs.tests != 1 {
		t.Fatalf("provider tests = %d", fs.tests)
	}
}
