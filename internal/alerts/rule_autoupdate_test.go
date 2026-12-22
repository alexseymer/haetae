package alerts_test

import (
	"testing"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/alerts"
	"github.com/alexseymer/haetae/internal/store"
)

func TestAutoUpdateFailedRule(t *testing.T) {
	host := uuid.MustParse("22222222-2222-2222-2222-222222222222")
	snap := alerts.Snapshot{PausedUpdates: []alerts.PausedUpdateFact{{
		HostID: host, HostName: "h1", Stack: "shop", Status: store.UpdateRolledBack,
	}}}
	got := alerts.EvaluateRules(snap)
	var found *alerts.Candidate
	for i := range got {
		if got[i].Rule == store.RuleAutoUpdateFailed {
			found = &got[i]
		}
	}
	if found == nil {
		t.Fatal("rule did not fire")
	}
	if found.Severity != store.SeverityHigh {
		t.Fatalf("severity %s", found.Severity)
	}
	if found.DedupeKey != store.RuleAutoUpdateFailed+"|"+host.String()+"|shop" {
		t.Fatalf("dedupe %s", found.DedupeKey)
	}
	if found.Summary != "automatic update of shop rolled back, automatic updates paused" {
		t.Fatalf("summary %q", found.Summary)
	}

	snap.PausedUpdates[0].Status = store.UpdateRollbackFailed
	got = alerts.EvaluateRules(snap)
	found = nil
	for i := range got {
		if got[i].Rule == store.RuleAutoUpdateFailed {
			found = &got[i]
		}
	}
	if found == nil || found.Severity != store.SeverityCritical {
		t.Fatalf("rollback_failed: %+v", found)
	}

	if n := len(alerts.EvaluateRules(alerts.Snapshot{})); n != 0 {
		t.Fatalf("empty snapshot fired %d", n)
	}
}
