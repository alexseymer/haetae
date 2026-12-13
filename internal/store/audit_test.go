//go:build integration

package store_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/audit"
	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/store/storetest"
)

func TestAuditLogAppendOnlyAndTenantIsolation(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	orgA, err := s.CreateOrg(ctx, "audit-a")
	if err != nil {
		t.Fatal(err)
	}
	orgB, err := s.CreateOrg(ctx, "audit-b")
	if err != nil {
		t.Fatal(err)
	}
	userA, err := s.CreateUser(ctx, orgA.ID, "a@audit.test", "a-long-enough-password", "admin")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 3, 12, 15, 0, 0, 0, time.UTC)
	actor := userA.ID
	canary := "sk_" + "live_auditCanarySecret99999999"

	row, err := s.InsertAuditLog(ctx, store.AuditLog{
		OrgID: orgA.ID, At: at, ActorKind: audit.ActorUser, ActorID: &actor,
		Trigger: audit.TriggerUI, ActionKind: audit.ActionDeploy,
		Target: "shop", Result: "queued",
		Detail: json.RawMessage(`{"deploy_id":"` + uuid.New().String() + `"}`),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Application role: INSERT and SELECT work; UPDATE and DELETE fail.
	scoped := s.ForOrg(orgA.ID)
	if err := audit.Record(ctx, scoped, audit.Entry{
		OrgID: orgA.ID, At: at.Add(time.Second), ActorKind: audit.ActorUser, ActorID: &actor,
		Trigger: audit.TriggerUI, ActionKind: audit.ActionSettingChange,
		Target: "org_settings", Result: "ok",
		Detail: map[string]any{"autonomy": "suggest", "token": canary},
	}); err != nil {
		t.Fatalf("scoped INSERT: %v", err)
	}
	list, err := scoped.ListAuditLogs(ctx, orgA.ID, store.AuditFilter{Limit: 10})
	if err != nil || len(list) < 2 {
		t.Fatalf("scoped SELECT: %v len=%d", err, len(list))
	}
	for _, e := range list {
		if strings.Contains(string(e.Detail), canary) {
			t.Fatalf("canary in stored detail: %s", e.Detail)
		}
	}

	if err := scoped.ExecForTest(ctx, `UPDATE audit_log SET result = 'tampered' WHERE id = $1`, row.ID); err == nil {
		t.Fatal("scoped UPDATE should fail")
	} else if !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("UPDATE want permission denied, got %v", err)
	}
	if err := scoped.ExecForTest(ctx, `DELETE FROM audit_log WHERE id = $1`, row.ID); err == nil {
		t.Fatal("scoped DELETE should fail")
	} else if !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("DELETE want permission denied, got %v", err)
	}

	// Tenant isolation: org B sees nothing of A.
	b := s.ForOrg(orgB.ID)
	leaked, err := b.ListAuditLogs(ctx, orgB.ID, store.AuditFilter{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(leaked) != 0 {
		t.Fatalf("org B saw %d entries", len(leaked))
	}
	var n int
	if err := b.QueryRowForTest(ctx, `SELECT count(*) FROM audit_log WHERE org_id = $1`, orgA.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("scoped B counted %d of A's rows", n)
	}
}

func TestAuditLogOwnerCannotMutate(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, err := s.CreateOrg(ctx, "audit-owner")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 3, 13, 12, 0, 0, 0, time.UTC)
	row, err := s.InsertAuditLog(ctx, store.AuditLog{
		OrgID: org.ID, At: at, ActorKind: audit.ActorSystem,
		Trigger: audit.TriggerAuto, ActionKind: audit.ActionDeploy,
		Target: "x", Result: "ok", Detail: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Owner (plain store pool) is refused by the immutability triggers.
	if err := s.ExecForTest(ctx, `UPDATE audit_log SET result = 'tampered' WHERE id = $1`, row.ID); err == nil {
		t.Fatal("owner UPDATE should fail")
	} else if !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("owner UPDATE want append-only, got %v", err)
	}
	if err := s.ExecForTest(ctx, `DELETE FROM audit_log WHERE id = $1`, row.ID); err == nil {
		t.Fatal("owner DELETE should fail")
	} else if !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("owner DELETE want append-only, got %v", err)
	}
	if err := s.ExecForTest(ctx, `TRUNCATE audit_log`); err == nil {
		t.Fatal("owner TRUNCATE should fail")
	} else if !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("owner TRUNCATE want append-only, got %v", err)
	}
	// Test helper may reset only with an explicit session bypass.
	if err := s.TruncateAuditLogForTest(ctx); err != nil {
		t.Fatalf("TruncateAuditLogForTest: %v", err)
	}
	cleared, err := s.ListAuditLogs(ctx, org.ID, store.AuditFilter{Limit: 10})
	if err != nil || len(cleared) != 0 {
		t.Fatalf("after test reset: len=%d err=%v", len(cleared), err)
	}
}

func TestAuditLogOneEntryPerActionKind(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, err := s.CreateOrg(ctx, "audit-kinds")
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.CreateUser(ctx, org.ID, "kinds@audit.test", "a-long-enough-password", "admin")
	if err != nil {
		t.Fatal(err)
	}
	uid := u.ID
	base := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	cases := []audit.Entry{
		{OrgID: org.ID, At: base, ActorKind: audit.ActorUser, ActorID: &uid, Trigger: audit.TriggerUI, ActionKind: audit.ActionDeploy, Target: "stack-a", Result: "queued"},
		{OrgID: org.ID, At: base.Add(time.Second), ActorKind: audit.ActorUser, ActorID: &uid, Trigger: audit.TriggerUI, ActionKind: audit.ActionRollback, Target: "stack-a", Result: "queued"},
		{OrgID: org.ID, At: base.Add(2 * time.Second), ActorKind: audit.ActorOperator, Trigger: audit.TriggerChat, ActionKind: audit.ActionRestart, Target: "c1", Result: "awaiting_approval", Detail: map[string]any{"origin": "proposed"}},
		{OrgID: org.ID, At: base.Add(3 * time.Second), ActorKind: audit.ActorOperator, Trigger: audit.TriggerAuto, ActionKind: audit.ActionRestart, Target: "c1", Result: "sent", Detail: map[string]any{"origin": "auto"}},
		{OrgID: org.ID, At: base.Add(4 * time.Second), ActorKind: audit.ActorUser, ActorID: &uid, Trigger: audit.TriggerChat, ActionKind: audit.ActionApproval, Target: "c1", Result: "approved", Detail: map[string]any{"action_id": uuid.New().String()}},
		{OrgID: org.ID, At: base.Add(5 * time.Second), ActorKind: audit.ActorUser, ActorID: &uid, Trigger: audit.TriggerUI, ActionKind: audit.ActionSettingChange, Target: "org_settings", Result: "ok", Detail: map[string]any{"autonomy": "act", "ai_digest_enabled": false}},
	}
	for _, e := range cases {
		if err := audit.Record(ctx, s, e); err != nil {
			t.Fatalf("%s: %v", e.ActionKind, err)
		}
	}
	// Exactly one deploy, rollback, approval, setting_change; two restarts (proposal + auto).
	for _, kind := range []string{audit.ActionDeploy, audit.ActionRollback, audit.ActionApproval, audit.ActionSettingChange} {
		list, err := s.ListAuditLogs(ctx, org.ID, store.AuditFilter{ActionKind: kind, Limit: 10})
		if err != nil || len(list) != 1 {
			t.Fatalf("%s: len=%d err=%v", kind, len(list), err)
		}
		if list[0].ActorKind == "" || list[0].Trigger == "" {
			t.Fatalf("%s missing actor/trigger: %+v", kind, list[0])
		}
	}
	restarts, err := s.ListAuditLogs(ctx, org.ID, store.AuditFilter{ActionKind: audit.ActionRestart, Limit: 10})
	if err != nil || len(restarts) != 2 {
		t.Fatalf("restart: len=%d err=%v", len(restarts), err)
	}
}

func TestAuditLogKeysetPaginationSameSecond(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, err := s.CreateOrg(ctx, "audit-page")
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var ids []uuid.UUID
	for i := 0; i < 5; i++ {
		row, err := s.InsertAuditLog(ctx, store.AuditLog{
			OrgID: org.ID, At: base.Add(time.Duration(i) * time.Microsecond),
			ActorKind: audit.ActorSystem, Trigger: audit.TriggerAuto,
			ActionKind: audit.ActionDeploy, Target: "p", Result: "ok",
			Detail: json.RawMessage(`{}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, row.ID)
	}
	first, err := s.ListAuditLogs(ctx, org.ID, store.AuditFilter{Limit: 2})
	if err != nil || len(first) != 2 {
		t.Fatalf("first page: len=%d err=%v", len(first), err)
	}
	// Newest first: last inserted is first.
	if first[0].ID != ids[4] || first[1].ID != ids[3] {
		t.Fatalf("first page order: %v then %v", first[0].ID, first[1].ID)
	}
	next, err := s.ListAuditLogs(ctx, org.ID, store.AuditFilter{
		Before: first[1].At, BeforeID: first[1].ID, Limit: 2,
	})
	if err != nil || len(next) != 2 {
		t.Fatalf("second page: len=%d err=%v", len(next), err)
	}
	if next[0].ID != ids[2] || next[1].ID != ids[1] {
		t.Fatalf("second page skipped rows: %v %v", next[0].ID, next[1].ID)
	}
	last, err := s.ListAuditLogs(ctx, org.ID, store.AuditFilter{
		Before: next[1].At, BeforeID: next[1].ID, Limit: 2,
	})
	if err != nil || len(last) != 1 || last[0].ID != ids[0] {
		t.Fatalf("third page: %+v err=%v", last, err)
	}
}
