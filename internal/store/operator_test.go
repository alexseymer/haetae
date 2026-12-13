//go:build integration

package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/store"
)

func TestOperatorSettingsDefaultsAndRoundTrip(t *testing.T) {
	o := seedTwoOrgs(t)
	ctx := context.Background()
	org, err := o.s.CreateOrg(ctx, "fresh")
	if err != nil {
		t.Fatal(err)
	}
	got, err := o.s.GetOperatorSettings(ctx, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.AIEnabled || got.Autonomy != "report" || got.DailyTokenCap != 200000 {
		t.Fatalf("defaults = %+v", got)
	}
	want := store.OperatorSettings{AIEnabled: true, Autonomy: "act", DailyTokenCap: 5, AIDigestEnabled: true}
	if err := o.s.SetOperatorSettings(ctx, org.ID, want); err != nil {
		t.Fatal(err)
	}
	if got, _ = o.s.GetOperatorSettings(ctx, org.ID); got != want {
		t.Fatalf("got %+v want %+v", got, want)
	}
	if err := o.s.SetAIDigestEnabled(ctx, org.ID, false); err != nil {
		t.Fatal(err)
	}
	if got, _ = o.s.GetOperatorSettings(ctx, org.ID); got.AIDigestEnabled {
		t.Fatalf("digest flag not stored: %+v", got)
	}
	// SetOperatorSettings writes ai_digest_enabled in the same statement.
	wantOff := store.OperatorSettings{AIEnabled: true, Autonomy: "suggest", DailyTokenCap: 9, AIDigestEnabled: false}
	if err := o.s.SetOperatorSettings(ctx, org.ID, wantOff); err != nil {
		t.Fatal(err)
	}
	if got, _ = o.s.GetOperatorSettings(ctx, org.ID); got != wantOff {
		t.Fatalf("atomic write got %+v want %+v", got, wantOff)
	}
	// Turning digests off must not drop the organisation from the Briefing schedule.
	borgs, err := o.s.BriefingOrgs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, b := range borgs {
		if b.OrgID == org.ID {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("BriefingOrgs lost the organisation after digests were turned off")
	}
	dorgs, err := o.s.DigestOrgs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dorgs {
		if d.OrgID == org.ID && d.Enabled {
			t.Fatalf("DigestOrgs still Enabled after SetAIDigestEnabled(false): %+v", d)
		}
	}
	if err := o.s.SetOperatorSettings(ctx, org.ID, store.OperatorSettings{Autonomy: "root"}); err == nil {
		t.Fatal("bad autonomy accepted")
	}
}

// TestOperatorSettingsWriteIsAtomic checks that a rejected SetOperatorSettings
// call leaves every field unchanged (validation runs before the one statement
// that writes ai_enabled, autonomy, cap and ai_digest_enabled together).
func TestOperatorSettingsWriteIsAtomic(t *testing.T) {
	o := seedTwoOrgs(t)
	ctx := context.Background()
	org, err := o.s.CreateOrg(ctx, "atomic-ops")
	if err != nil {
		t.Fatal(err)
	}
	before := store.OperatorSettings{AIEnabled: true, Autonomy: "act", DailyTokenCap: 7, AIDigestEnabled: true}
	if err := o.s.SetOperatorSettings(ctx, org.ID, before); err != nil {
		t.Fatal(err)
	}
	if err := o.s.SetOperatorSettings(ctx, org.ID, store.OperatorSettings{
		AIEnabled: false, Autonomy: "root", DailyTokenCap: 1, AIDigestEnabled: false,
	}); err == nil {
		t.Fatal("bad autonomy accepted")
	}
	got, err := o.s.GetOperatorSettings(ctx, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got != before {
		t.Fatalf("rejected write changed settings: got %+v want %+v", got, before)
	}
}

func TestOperatorUsageUpsertPerUTCDay(t *testing.T) {
	o := seedTwoOrgs(t)
	ctx := context.Background()
	day := time.Date(2030, 1, 2, 23, 59, 0, 0, time.UTC)
	for i := 0; i < 2; i++ {
		if err := o.s.AddUsage(ctx, o.orgA.ID, day, 10, 5); err != nil {
			t.Fatal(err)
		}
	}
	u, err := o.s.UsageToday(ctx, o.orgA.ID, day)
	if err != nil || u.InputTokens != 20 || u.OutputTokens != 10 || u.Calls != 2 || u.Total() != 30 {
		t.Fatalf("usage = %+v, %v", u, err)
	}
	if u, _ = o.s.UsageToday(ctx, o.orgA.ID, day.Add(2*time.Minute)); u.Total() != 0 {
		t.Fatalf("next UTC day should start empty: %+v", u)
	}
	if u, _ = o.s.UsageToday(ctx, o.orgB.ID, day); u.Total() != 0 {
		t.Fatalf("other org: %+v", u)
	}
}

func TestOperatorEvidenceRoundTripAndUniqueSeq(t *testing.T) {
	o := seedTwoOrgs(t)
	ctx := context.Background()
	conv := uuid.New()
	mk := func(seq int) store.AIEvidence {
		return store.AIEvidence{OrgID: o.orgA.ID, ConversationID: conv, Seq: seq, Kind: "logs", Title: "t",
			Data: []byte(`{"untrusted":{"lines":["x"]}}`), Link: "/hosts/x?tab=logs"}
	}
	if _, err := o.s.InsertEvidence(ctx, mk(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := o.s.InsertEvidence(ctx, mk(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := o.s.InsertEvidence(ctx, mk(1)); err == nil {
		t.Fatal("duplicate (conversation, seq) accepted")
	}
	evs, err := o.s.GetEvidence(ctx, o.orgA.ID, conv)
	if err != nil || len(evs) != 2 || evs[0].Seq != 1 || evs[1].Seq != 2 || evs[0].Trusted {
		t.Fatalf("evidence = %+v, %v", evs, err)
	}
	if other, _ := o.s.GetEvidence(ctx, o.orgB.ID, conv); len(other) != 0 {
		t.Fatal("other org read evidence")
	}
}

func TestOperatorActionLifecycle(t *testing.T) {
	o := seedTwoOrgs(t)
	ctx := context.Background()
	userA, err := o.s.UserByEmail(ctx, "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	ev, err := o.s.InsertEvidence(ctx, store.AIEvidence{OrgID: o.orgA.ID, ConversationID: uuid.New(), Seq: 1, Kind: "containers", Trusted: true, Title: "t"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := o.s.InsertAction(ctx, store.AIAction{OrgID: o.orgA.ID, HostID: &o.hostA.ID, ContainerID: "a-c",
		Level: "suggest", Origin: "proposed", Outcome: "awaiting_approval", Reason: "r", EvidenceIDs: []uuid.UUID{ev.ID}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := o.s.GetAction(ctx, o.orgA.ID, a.ID)
	if err != nil || got.Outcome != "awaiting_approval" || len(got.EvidenceIDs) != 1 || got.EvidenceIDs[0] != ev.ID {
		t.Fatalf("action = %+v, %v", got, err)
	}
	if got.ApprovedBy != nil || got.ApprovedAt != nil {
		t.Fatalf("unclaimed action has approver: %+v", got)
	}
	if _, err := o.s.GetAction(ctx, o.orgB.ID, a.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("foreign GetAction err = %v", err)
	}
	if _, err := o.s.ClaimApprovedAction(ctx, o.orgB.ID, a.ID, userA.ID, time.Time{}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("foreign claim err = %v", err)
	}
	if _, err := o.s.ClaimApprovedAction(ctx, o.orgA.ID, a.ID, uuid.Nil, time.Time{}); err == nil {
		t.Fatal("nil approvedBy accepted")
	}
	// An approver from another Organisation is refused and records nothing.
	userB, err := o.s.UserByEmail(ctx, "b@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.s.ClaimApprovedAction(ctx, o.orgA.ID, a.ID, userB.ID, time.Time{}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("foreign approver claim err = %v", err)
	}
	// A proposal created before notBefore has expired and is not claimed.
	if _, err := o.s.ClaimApprovedAction(ctx, o.orgA.ID, a.ID, userA.ID, time.Now().Add(time.Hour)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired claim err = %v", err)
	}
	if still, err := o.s.GetAction(ctx, o.orgA.ID, a.ID); err != nil || still.Outcome != "awaiting_approval" || still.ApprovedBy != nil {
		t.Fatalf("after refused claims: %+v, %v", still, err)
	}
	before := time.Now().UTC().Add(-time.Second)
	c, err := o.s.ClaimApprovedAction(ctx, o.orgA.ID, a.ID, userA.ID, time.Time{})
	if err != nil || c.Outcome != "sent" || c.Origin != "approved" {
		t.Fatalf("claim = %+v, %v", c, err)
	}
	if c.ApprovedBy == nil || *c.ApprovedBy != userA.ID || c.ApprovedAt == nil || c.ApprovedAt.Before(before) {
		t.Fatalf("approver not recorded: by=%v at=%v", c.ApprovedBy, c.ApprovedAt)
	}
	if _, err := o.s.ClaimApprovedAction(ctx, o.orgA.ID, a.ID, userA.ID, time.Time{}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second claim err = %v", err)
	}
	list, err := o.s.ListActions(ctx, o.orgA.ID, 10)
	if err != nil || len(list) == 0 || list[0].ID != a.ID || list[0].ApprovedBy == nil || *list[0].ApprovedBy != userA.ID {
		t.Fatalf("ListActions = %+v, %v", list, err)
	}
	other, err := o.s.ListActions(ctx, o.orgB.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range other {
		if row.ID == a.ID {
			t.Fatalf("ListActions leaked org A action: %+v", other)
		}
	}
	if err := o.s.UpdateActionOutcome(ctx, o.orgA.ID, a.ID, "succeeded", "ok"); err != nil {
		t.Fatal(err)
	}
	if n, _ := o.s.CountRecentRestarts(ctx, o.orgA.ID, "a-c", time.Now().Add(-time.Hour)); n != 1 {
		t.Fatalf("recent restarts = %d", n)
	}
	if n, _ := o.s.CountRecentRestarts(ctx, o.orgA.ID, "a-c", time.Now().Add(time.Minute)); n != 0 {
		t.Fatalf("future since = %d", n)
	}
	if err := o.s.UpdateActionOutcome(ctx, o.orgB.ID, a.ID, "failed", ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("foreign update err = %v", err)
	}
}

func TestOperatorTablesIsolatedByRLS(t *testing.T) {
	o := seedTwoOrgs(t)
	ctx := context.Background()
	userA, err := o.s.UserByEmail(ctx, "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	// Claim an org A action so approved_by is set; org B must not read it.
	pending, err := o.s.InsertAction(ctx, store.AIAction{
		OrgID: o.orgA.ID, HostID: &o.hostA.ID, ContainerID: "claim-c",
		Level: "suggest", Origin: "proposed", Outcome: "awaiting_approval",
	})
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := o.s.ClaimApprovedAction(ctx, o.orgA.ID, pending.ID, userA.ID, time.Time{})
	if err != nil || claimed.ApprovedBy == nil {
		t.Fatalf("claim = %+v, %v", claimed, err)
	}
	b := o.s.ForOrg(o.orgB.ID)
	for _, table := range []string{"ai_evidence", "ai_usage", "ai_actions"} {
		var other int
		if err := b.QueryRowForTest(ctx, "SELECT count(*) FROM "+table+" WHERE org_id = $1", o.orgA.ID).Scan(&other); err != nil {
			t.Fatal(err)
		}
		if other != 0 {
			t.Errorf("%s: org B read %d rows of org A", table, other)
		}
	}
	// Crafted query: another Organisation cannot read the approver column.
	var leaked int
	if err := b.QueryRowForTest(ctx, `
		SELECT count(*) FROM ai_actions
		WHERE approved_by = $1 OR id = $2`, userA.ID, pending.ID).Scan(&leaked); err != nil {
		t.Fatal(err)
	}
	if leaked != 0 {
		t.Fatalf("org B read approver/action of org A: %d rows", leaked)
	}
	// Typed accessors through the scoped view also see only their own rows.
	if n, err := b.UsageToday(ctx, o.orgA.ID, time.Now()); err != nil || n.Total() != 0 {
		t.Fatalf("scoped UsageToday of another org = %+v, %v", n, err)
	}
	if _, err := b.GetAction(ctx, o.orgA.ID, pending.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
	list, err := b.ListActions(ctx, o.orgA.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("ListActions leaked org A rows (incl. approver): %+v", list)
	}
}

func TestOrgAutonomyIsReportWhileAIIsOff(t *testing.T) {
	o := seedTwoOrgs(t)
	ctx := context.Background()
	org, err := o.s.CreateOrg(ctx, "autonomy")
	if err != nil {
		t.Fatal(err)
	}
	set := func(enabled bool, level string) {
		t.Helper()
		if err := o.s.SetOperatorSettings(ctx, org.ID, store.OperatorSettings{AIEnabled: enabled, Autonomy: level, DailyTokenCap: 1, AIDigestEnabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	for _, level := range []string{"suggest", "act"} {
		set(true, level)
		if got, err := o.s.OrgAutonomy(ctx, org.ID); err != nil || got != level {
			t.Fatalf("enabled %s: %q %v", level, got, err)
		}
		set(false, level)
		if got, err := o.s.OrgAutonomy(ctx, org.ID); err != nil || got != "report" {
			t.Fatalf("disabled with stored %s: %q %v, want report", level, got, err)
		}
	}
}
