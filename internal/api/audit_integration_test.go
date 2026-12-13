//go:build integration

package api

import (
	"context"
	"encoding/json"
	"net/http"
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
