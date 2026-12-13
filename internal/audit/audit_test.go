package audit_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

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

func TestRecordRequiresClockTimestamp(t *testing.T) {
	err := audit.Record(context.Background(), &memInserter{}, audit.Entry{
		OrgID: uuid.New(), ActorKind: audit.ActorSystem, Trigger: audit.TriggerAuto,
		ActionKind: audit.ActionDeploy,
	})
	if err == nil {
		t.Fatal("expected error for zero At")
	}
}
