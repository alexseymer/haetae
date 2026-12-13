//go:build integration

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/audit"
	"github.com/alexseymer/haetae/internal/auth"
	"github.com/alexseymer/haetae/internal/store"
)

func TestAuditAPIListsAndFilters(t *testing.T) {
	e := newEnv(t)
	org, admin := e.addOrgWithUser("audit-api", "admin@audit-api.test", "admin")
	_, otherMember := e.addOrgWithUser("audit-api-other", "member@audit-api-other.test", "member")

	ctx := context.Background()
	at := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	users, err := e.st.ListUsers(ctx, org.ID)
	if err != nil || len(users) != 1 {
		t.Fatalf("list users: %v %d", err, len(users))
	}
	actor := users[0].ID
	if err := audit.Record(ctx, e.st, audit.Entry{
		OrgID: org.ID, At: at, ActorKind: audit.ActorUser, ActorID: &actor,
		Trigger: audit.TriggerUI, ActionKind: audit.ActionDeploy, Target: "web", Result: "queued",
		Detail: map[string]any{"deploy_id": uuid.New().String()},
	}); err != nil {
		t.Fatal(err)
	}
	if err := audit.Record(ctx, e.st, audit.Entry{
		OrgID: org.ID, At: at.Add(time.Minute), ActorKind: audit.ActorUser, ActorID: &actor,
		Trigger: audit.TriggerUI, ActionKind: audit.ActionSettingChange, Target: "org_settings", Result: "ok",
		Detail: map[string]any{"autonomy": "suggest"},
	}); err != nil {
		t.Fatal(err)
	}

	anon := e.newClient()
	if s := anon.get("/api/audit", nil); s != http.StatusUnauthorized {
		t.Fatalf("anon: %d", s)
	}

	var all struct {
		Entries []map[string]any `json:"entries"`
	}
	if s := admin.get("/api/audit", &all); s != http.StatusOK {
		t.Fatalf("list: %d", s)
	}
	if len(all.Entries) != 2 {
		t.Fatalf("want 2 entries, got %d", len(all.Entries))
	}

	var filtered struct {
		Entries []map[string]any `json:"entries"`
	}
	if s := admin.get("/api/audit?actionKind=deploy", &filtered); s != http.StatusOK {
		t.Fatalf("filter: %d", s)
	}
	if len(filtered.Entries) != 1 || filtered.Entries[0]["actionKind"] != "deploy" {
		t.Fatalf("filter deploy: %+v", filtered.Entries)
	}

	from := at.Add(30 * time.Second).UTC().Format(time.RFC3339)
	var ranged struct {
		Entries []map[string]any `json:"entries"`
	}
	if s := admin.get("/api/audit?from="+from, &ranged); s != http.StatusOK {
		t.Fatalf("from: %d", s)
	}
	if len(ranged.Entries) != 1 || ranged.Entries[0]["actionKind"] != "setting_change" {
		t.Fatalf("time range: %+v", ranged.Entries)
	}

	if s := otherMember.get("/api/audit", nil); s != http.StatusForbidden {
		t.Fatalf("other org member: %d", s)
	}

	// Same-org member is admin-only forbidden.
	hash, err := auth.HashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.CreateUser(ctx, org.ID, "member-same@audit-api.test", hash, "member"); err != nil {
		t.Fatal(err)
	}
	sameMember := e.newClient()
	if s := sameMember.post("/api/login", map[string]string{
		"email": "member-same@audit-api.test", "password": testPassword,
	}, nil); s != http.StatusOK {
		t.Fatalf("same-org member login: %d", s)
	}
	if s := sameMember.get("/api/audit", nil); s != http.StatusForbidden {
		t.Fatalf("same-org member: %d", s)
	}

	if s, _, body := admin.do(http.MethodDelete, "/api/audit", map[string]any{}); s != http.StatusNotFound {
		t.Fatalf("DELETE /api/audit: %d %s", s, body)
	}
	if s, _, body := admin.do(http.MethodPatch, "/api/audit/"+uuid.New().String(), map[string]any{"result": "x"}); s != http.StatusNotFound {
		t.Fatalf("PATCH entry: %d %s", s, body)
	}
}

func TestAuditAPIPaginationAndValidation(t *testing.T) {
	e := newEnv(t)
	org, admin := e.addOrgWithUser("audit-page", "admin@audit-page.test", "admin")
	ctx := context.Background()
	base := time.Date(2026, 7, 1, 15, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		if err := audit.Record(ctx, e.st, audit.Entry{
			OrgID: org.ID, At: base.Add(time.Duration(i) * time.Microsecond),
			ActorKind: audit.ActorSystem, Trigger: audit.TriggerAuto,
			ActionKind: audit.ActionDeploy, Target: "p", Result: "ok",
		}); err != nil {
			t.Fatal(err)
		}
	}
	var page1 struct {
		Entries []map[string]any `json:"entries"`
		Next    *struct {
			At string `json:"at"`
			ID string `json:"id"`
		} `json:"next"`
	}
	if s := admin.get("/api/audit?limit=2", &page1); s != http.StatusOK {
		t.Fatalf("page1: %d", s)
	}
	if len(page1.Entries) != 2 || page1.Next == nil {
		t.Fatalf("page1: %+v", page1)
	}
	at, ok := page1.Entries[0]["at"].(string)
	if !ok || !strings.Contains(at, ".") {
		t.Fatalf("at must include microseconds: %v", page1.Entries[0]["at"])
	}
	var page2 struct {
		Entries []map[string]any `json:"entries"`
		Next    *struct {
			At string `json:"at"`
			ID string `json:"id"`
		} `json:"next"`
	}
	q := "/api/audit?limit=2&before=" + page1.Next.At + "&beforeId=" + page1.Next.ID
	if s := admin.get(q, &page2); s != http.StatusOK {
		t.Fatalf("page2: %d", s)
	}
	if len(page2.Entries) != 2 {
		t.Fatalf("page2 len=%d", len(page2.Entries))
	}
	if page1.Entries[0]["id"] == page2.Entries[0]["id"] {
		t.Fatal("pagination repeated a row")
	}
	if s, _, body := admin.do(http.MethodGet, "/api/audit?before="+page1.Next.At, nil); s != http.StatusBadRequest {
		t.Fatalf("before alone: %d %s", s, body)
	}
	from := base.Add(time.Hour).UTC().Format(time.RFC3339)
	to := base.UTC().Format(time.RFC3339)
	if s, _, body := admin.do(http.MethodGet, "/api/audit?from="+from+"&to="+to, nil); s != http.StatusBadRequest {
		t.Fatalf("from>to: %d %s", s, body)
	}
}

func TestAuditNewActionKindsViaAPI(t *testing.T) {
	e := newEnv(t)
	org, admin := e.addOrgWithUser("audit-kinds-api", "admin@audit-kinds-api.test", "admin")
	ctx := context.Background()

	if s, _, raw := admin.do(http.MethodPost, "/api/users", map[string]any{
		"email": "new@audit-kinds-api.test", "password": testPassword, "role": "member",
	}); s != http.StatusCreated {
		t.Fatalf("create user: %d %s", s, raw)
	}
	list, err := e.st.ListAuditLogs(ctx, org.ID, store.AuditFilter{ActionKind: audit.ActionUserCreate, Limit: 5})
	if err != nil || len(list) != 1 {
		t.Fatalf("user_create audit: len=%d err=%v", len(list), err)
	}

	if s, _, raw := admin.do(http.MethodPost, "/api/hosts/enrollment", map[string]any{
		"name": "audit-host-1", "ttlHours": 1,
	}); s != http.StatusCreated {
		t.Fatalf("enrollment: %d %s", s, raw)
	}
	toks, err := e.st.ListAuditLogs(ctx, org.ID, store.AuditFilter{ActionKind: audit.ActionEnrollmentToken, Limit: 5})
	if err != nil || len(toks) != 1 {
		t.Fatalf("enrollment_token audit: len=%d err=%v", len(toks), err)
	}

	host := e.addHost(org.ID, "audit-proj-host")
	var created map[string]any
	if s, _, raw := admin.do(http.MethodPost, "/api/hosts/"+host.ID.String()+"/projects", map[string]any{
		"name": "audit-shop",
		"source": map[string]any{
			"kind": "inline", "inlineCompose": "services:\n  web:\n    image: nginx\n",
		},
	}); s != http.StatusCreated {
		t.Fatalf("create project: %d %s", s, raw)
	} else if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	creates, err := e.st.ListAuditLogs(ctx, org.ID, store.AuditFilter{ActionKind: audit.ActionProjectCreate, Limit: 5})
	if err != nil || len(creates) != 1 {
		t.Fatalf("project_create audit: len=%d err=%v", len(creates), err)
	}
	pid := created["project"].(map[string]any)["id"].(string)
	if s, _, raw := admin.do(http.MethodDelete, "/api/projects/"+pid+"?force=1", map[string]any{}); s != http.StatusNoContent {
		t.Fatalf("delete project: %d %s", s, raw)
	}
	deletes, err := e.st.ListAuditLogs(ctx, org.ID, store.AuditFilter{ActionKind: audit.ActionProjectDelete, Limit: 5})
	if err != nil || len(deletes) != 1 {
		t.Fatalf("project_delete audit: len=%d err=%v", len(deletes), err)
	}

	if s, _, raw := admin.do(http.MethodDelete, "/api/hosts/"+host.ID.String(), map[string]any{}); s != http.StatusNoContent {
		t.Fatalf("revoke host: %d %s", s, raw)
	}
	revokes, err := e.st.ListAuditLogs(ctx, org.ID, store.AuditFilter{ActionKind: audit.ActionHostRevoke, Limit: 5})
	if err != nil || len(revokes) != 1 {
		t.Fatalf("host_revoke audit: len=%d err=%v", len(revokes), err)
	}

	body := map[string]any{
		"timeZone": "UTC", "briefingHour": 8, "cpuPct": 90, "memPct": 90, "diskPct": 90,
		"sustainedS": 60, "offlineAfterS": 120,
	}
	if s, _, raw := admin.do(http.MethodPut, "/api/settings/alerts", body); s != http.StatusOK {
		t.Fatalf("alert settings: %d %s", s, raw)
	}
	sets, err := e.st.ListAuditLogs(ctx, org.ID, store.AuditFilter{
		ActionKind: audit.ActionSettingChange, Limit: 5,
	})
	if err != nil || len(sets) != 1 || sets[0].Target != "alert_settings" {
		t.Fatalf("alert settings audit: %+v err=%v", sets, err)
	}
	if s, _, raw := admin.do(http.MethodPut, "/api/settings/alerts", body); s != http.StatusOK {
		t.Fatalf("alert settings noop: %d %s", s, raw)
	}
	sets2, err := e.st.ListAuditLogs(ctx, org.ID, store.AuditFilter{
		ActionKind: audit.ActionSettingChange, Limit: 5,
	})
	if err != nil || len(sets2) != 1 {
		t.Fatalf("noop must not audit again: len=%d err=%v", len(sets2), err)
	}

	if s, _, raw := admin.do(http.MethodPut, "/api/settings/updates", map[string]any{"autoPull": true}); s != http.StatusOK {
		t.Fatalf("update settings: %d %s", s, raw)
	}
	upd, err := e.st.ListAuditLogs(ctx, org.ID, store.AuditFilter{ActionKind: audit.ActionSettingChange, Limit: 5})
	if err != nil || len(upd) != 2 || upd[0].Target != "update_settings" {
		t.Fatalf("update settings audit: %+v err=%v", upd, err)
	}
}

func TestAuditSettingChangeViaOperatorAPI(t *testing.T) {
	fs := &fakeOperatorSettings{val: OperatorSettingsValue{
		Autonomy: "report", DailyTokenCap: 200000, AIDigestEnabled: true,
	}}
	e := newEnv(t, func(c *Config) { c.OperatorSettings = fs })
	org, admin := e.addOrgWithUser("audit-set", "admin@audit-set.test", "admin")

	body := map[string]any{
		"aiEnabled": true, "autonomy": "suggest", "dailyTokenCap": 1000, "aiDigestEnabled": false,
	}
	if s, _, raw := admin.do(http.MethodPut, "/api/settings/operator", body); s != http.StatusOK {
		t.Fatalf("put settings: %d %s", s, raw)
	}
	list, err := e.st.ListAuditLogs(context.Background(), org.ID, store.AuditFilter{
		ActionKind: audit.ActionSettingChange, Limit: 5,
	})
	if err != nil || len(list) != 1 {
		t.Fatalf("setting audit: len=%d err=%v", len(list), err)
	}
	if list[0].ActorKind != audit.ActorUser || list[0].Trigger != audit.TriggerUI {
		t.Fatalf("actor/trigger: %+v", list[0])
	}
	var detail map[string]any
	if err := json.Unmarshal(list[0].Detail, &detail); err != nil {
		t.Fatal(err)
	}
	if detail["autonomy"] != "suggest" || detail["ai_digest_enabled"] != false {
		t.Fatalf("detail: %v", detail)
	}
}
