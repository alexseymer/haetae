//go:build integration

package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/store/storetest"
)

func TestHostFindingCountsLeavesCoveredOutAndCountsNegligibleAsUnknown(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, h := seedScannedContainer(t, s, "sha256:fh")
	if err := s.ReplaceFindings(ctx, org.ID, "sha256:fh", []store.Finding{
		{VulnID: "CVE-A", Package: "a", Version: "1", Severity: "high"},
		{VulnID: "CVE-B", Package: "b", Version: "1", Severity: "critical"},
		{VulnID: "CVE-C", Package: "c", Version: "1", Severity: "negligible"},
		{VulnID: "CVE-D", Package: "d", Version: "1", Severity: "low"},
	}); err != nil {
		t.Fatal(err)
	}
	u, err := s.CreateUser(ctx, org.ID, uuid.NewString()+"@finding-history.test", "hash", "admin")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := s.ForOrg(org.ID).CreateVulnException(ctx, store.VulnException{
		OrgID: org.ID, VulnID: "CVE-B", Reason: "not reachable", CreatedBy: u.ID,
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	set, err := s.ActiveVulnExceptionsForOrg(ctx, org.ID, now)
	if err != nil {
		t.Fatal(err)
	}

	got, err := s.HostFindingCounts(ctx, org.ID, h.ID, set)
	if err != nil {
		t.Fatal(err)
	}
	want := store.FindingCounts{High: 1, Unknown: 1, Low: 1, Accepted: 1}
	if got != want {
		t.Fatalf("counts = %+v, want %+v", got, want)
	}
}

func TestRecordFindingCountsUpsertsPerDayAndHistoryRange(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, h := seedOrgHost(t, s)
	scoped := s.ForOrg(org.ID)
	today := time.Now().UTC().Truncate(24 * time.Hour)
	yesterday := today.AddDate(0, 0, -1)

	if err := scoped.RecordFindingCounts(ctx, org.ID, h.ID, today, store.FindingCounts{High: 2}); err != nil {
		t.Fatal(err)
	}
	// Same day again: the row is replaced, not duplicated.
	if err := scoped.RecordFindingCounts(ctx, org.ID, h.ID, today.Add(5*time.Hour), store.FindingCounts{High: 1, Accepted: 3}); err != nil {
		t.Fatal(err)
	}
	if err := scoped.RecordFindingCounts(ctx, org.ID, h.ID, yesterday, store.FindingCounts{Critical: 4}); err != nil {
		t.Fatal(err)
	}

	hist, err := scoped.FindingHistory(ctx, org.ID, h.ID, yesterday)
	if err != nil {
		t.Fatal(err)
	}
	if len(hist) != 2 {
		t.Fatalf("history has %d rows, want 2: %+v", len(hist), hist)
	}
	if !hist[0].Day.Equal(yesterday) || hist[0].Counts != (store.FindingCounts{Critical: 4}) {
		t.Fatalf("oldest row = %+v", hist[0])
	}
	if !hist[1].Day.Equal(today) || hist[1].Counts != (store.FindingCounts{High: 1, Accepted: 3}) {
		t.Fatalf("newest row = %+v", hist[1])
	}

	only, err := scoped.FindingHistory(ctx, org.ID, h.ID, today)
	if err != nil {
		t.Fatal(err)
	}
	if len(only) != 1 {
		t.Fatalf("range from today has %d rows, want 1", len(only))
	}
}

func TestPruneFindingCountsKeepsRecentDays(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, h := seedOrgHost(t, s)
	scoped := s.ForOrg(org.ID)
	now := time.Now().UTC()

	for _, ago := range []int{401, 399} {
		day := now.AddDate(0, 0, -ago)
		if err := scoped.RecordFindingCounts(ctx, org.ID, h.ID, day, store.FindingCounts{Low: 1}); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.PruneFindingCounts(ctx, now.AddDate(0, 0, -400))
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("pruned %d rows, want 1", n)
	}
	hist, err := scoped.FindingHistory(ctx, org.ID, h.ID, now.AddDate(0, 0, -500))
	if err != nil {
		t.Fatal(err)
	}
	if len(hist) != 1 {
		t.Fatalf("%d rows left, want 1", len(hist))
	}
}
