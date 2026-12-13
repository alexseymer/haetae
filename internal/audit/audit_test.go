package audit_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/audit"
	"github.com/alexseymer/haetae/internal/store"
)

type memInserter struct {
	last store.AuditLog
}

func (m *memInserter) InsertAuditLog(_ context.Context, e store.AuditLog) (store.AuditLog, error) {
	e.ID = uuid.New()
	m.last = e
	return e, nil
}

func TestRecordRedactsSecretCanaryInDetail(t *testing.T) {
	// Split so the source file does not look like a live credential to scanners.
	canary := "ghp_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
	in := &memInserter{}
	org := uuid.New()
	err := audit.Record(context.Background(), in, audit.Entry{
		OrgID: org, At: time.Now().UTC(), ActorKind: audit.ActorUser,
		Trigger: audit.TriggerUI, ActionKind: audit.ActionSettingChange,
		Target: "org_settings", Result: "ok",
		Detail: map[string]any{"note": "token=" + canary, "log_line": "ERROR stack dump " + canary},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := string(in.last.Detail)
	if strings.Contains(raw, canary) {
		t.Fatalf("canary still in detail: %s", raw)
	}
	var parsed map[string]any
	if err := json.Unmarshal(in.last.Detail, &parsed); err != nil {
		t.Fatalf("detail not JSON after redact: %v (%s)", err, raw)
	}
}

func TestRecordRedactsSecretCanaryInTarget(t *testing.T) {
	canary := "ghp_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
	in := &memInserter{}
	err := audit.Record(context.Background(), in, audit.Entry{
		OrgID: uuid.New(), At: time.Now().UTC(), ActorKind: audit.ActorUser,
		Trigger: audit.TriggerUI, ActionKind: audit.ActionProjectCreate,
		Target: "proj-" + canary, Result: "ok",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(in.last.Target, canary) {
		t.Fatalf("canary still in target: %q", in.last.Target)
	}
	if in.last.Target == "" {
		t.Fatal("target empty after redact")
	}
}

func TestRecordRequiresClockTimestamp(t *testing.T) {
	err := audit.Record(context.Background(), &memInserter{}, audit.Entry{
		OrgID: uuid.New(), ActorKind: audit.ActorSystem, Trigger: audit.TriggerAuto,
		ActionKind: audit.ActionDeploy,
	})
	if err == nil {
		t.Fatal("expected error for zero At")
	}
}

func TestRecordNilInserterReturnsError(t *testing.T) {
	before := audit.WriteFailures()
	err := audit.Record(context.Background(), nil, audit.Entry{
		OrgID: uuid.New(), At: time.Now().UTC(), ActorKind: audit.ActorSystem,
		Trigger: audit.TriggerAuto, ActionKind: audit.ActionDeploy,
	})
	if err == nil {
		t.Fatal("expected error for nil inserter")
	}
	if audit.WriteFailures() <= before {
		t.Fatal("nil inserter must count as a write failure")
	}
}

func TestTruncateOnRuneBoundaryAndStripsNUL(t *testing.T) {
	in := &memInserter{}
	// Build a string longer than 256 bytes that would split a multi-byte rune if cut naively.
	var b strings.Builder
	for b.Len() < 250 {
		b.WriteString("日") // 3 bytes each
	}
	b.WriteString("本") // ensure trailing multi-byte
	target := "a\x00b" + b.String()
	err := audit.Record(context.Background(), in, audit.Entry{
		OrgID: uuid.New(), At: time.Now().UTC(), ActorKind: audit.ActorUser,
		Trigger: audit.TriggerUI, ActionKind: audit.ActionDeploy,
		Target: target, Result: "ok\x00",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(in.last.Target, 0) || strings.ContainsRune(in.last.Result, 0) {
		t.Fatalf("NUL not stripped: target=%q result=%q", in.last.Target, in.last.Result)
	}
	if !utf8.ValidString(in.last.Target) {
		t.Fatalf("target not valid UTF-8: %q", in.last.Target)
	}
	if len(in.last.Target) > 256 {
		t.Fatalf("target len %d > 256", len(in.last.Target))
	}
	if in.last.Result != "ok" {
		t.Fatalf("result = %q", in.last.Result)
	}
}
