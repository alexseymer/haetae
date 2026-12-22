package updates

import (
	"testing"
	"time"
)

type fakeLookup struct {
	running   []Finding
	candidate []Finding
	candOK    bool
}

func (f fakeLookup) RunningFindings(orgID, runningImageID string) ([]Finding, error) {
	return f.running, nil
}
func (f fakeLookup) CandidateFindings(orgID, candidateDigest string) ([]Finding, bool, error) {
	return f.candidate, f.candOK, nil
}

func TestDecideTable(t *testing.T) {
	now := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	young := now.Add(-24 * time.Hour)
	old := now.Add(-72 * time.Hour)

	cases := []struct {
		name string
		in   Input
		want string
	}{
		{
			name: "same digest",
			in:   Input{RunningDigest: "sha256:aaa", CandidateDigest: "sha256:aaa", Status: "ok", Now: now},
			want: DecisionCurrent,
		},
		{
			name: "old eligible",
			in:   Input{RunningDigest: "sha256:aaa", CandidateDigest: "sha256:bbb", CandidateCreated: old, CandidateFirstSeen: old, Status: "ok", Now: now},
			want: DecisionEligible,
		},
		{
			name: "created unknown is not eligible even when long seen",
			in:   Input{RunningDigest: "sha256:aaa", CandidateDigest: "sha256:bbb", CandidateFirstSeen: old, Status: "ok", Now: now},
			want: DecisionUnknown,
		},
		{
			name: "first seen unknown waits",
			in:   Input{RunningDigest: "sha256:aaa", CandidateDigest: "sha256:bbb", CandidateCreated: old, Status: "ok", Now: now},
			want: DecisionWait,
		},
		{
			name: "backdated created but first seen recently waits",
			in:   Input{RunningDigest: "sha256:aaa", CandidateDigest: "sha256:bbb", CandidateCreated: old, CandidateFirstSeen: young, Status: "ok", Now: now},
			want: DecisionWait,
		},
		{
			name: "future created waits",
			in:   Input{RunningDigest: "sha256:aaa", CandidateDigest: "sha256:bbb", CandidateCreated: now.Add(time.Hour), CandidateFirstSeen: old, Status: "ok", Now: now},
			want: DecisionWait,
		},
		{
			name: "running digest unknown",
			in:   Input{CandidateDigest: "sha256:bbb", CandidateCreated: old, CandidateFirstSeen: old, Status: "ok", Now: now},
			want: DecisionUnknown,
		},
		{
			name: "young no critical",
			in: Input{
				RunningDigest: "sha256:aaa", CandidateDigest: "sha256:bbb", CandidateCreated: young,
				Status: "ok", Now: now, Lookup: fakeLookup{running: nil},
			},
			want: DecisionWait,
		},
		{
			name: "young critical fix verified",
			in: Input{
				RunningDigest: "sha256:aaa", CandidateDigest: "sha256:bbb", CandidateCreated: young,
				Status: "ok", Now: now, RunningImageID: "img",
				Lookup: fakeLookup{
					running:   []Finding{{VulnID: "CVE-1", Severity: "critical"}},
					candidate: []Finding{}, // CVE-1 absent → fixed
					candOK:    true,
				},
			},
			want: DecisionEligibleCriticalFix,
		},
		{
			name: "young critical still present",
			in: Input{
				RunningDigest: "sha256:aaa", CandidateDigest: "sha256:bbb", CandidateCreated: young,
				Status: "ok", Now: now,
				Lookup: fakeLookup{
					running:   []Finding{{VulnID: "CVE-1", Severity: "critical"}},
					candidate: []Finding{{VulnID: "CVE-1", Severity: "critical"}},
					candOK:    true,
				},
			},
			want: DecisionWait,
		},
		{
			name: "unknown registry",
			in:   Input{Status: "unknown", Error: "private registry"},
			want: DecisionUnknown,
		},
		{
			name: "young needs scan",
			in: Input{
				RunningDigest: "sha256:aaa", CandidateDigest: "sha256:bbb", CandidateCreated: young,
				Status: "ok", Now: now,
				Lookup: fakeLookup{
					running: []Finding{{VulnID: "CVE-1", Severity: "critical"}},
					candOK:  false,
				},
			},
			want: DecisionWait,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Decide(tc.in)
			if got.Decision != tc.want {
				t.Fatalf("decision=%s want %s reason=%s", got.Decision, tc.want, got.Reason)
			}
			if tc.name == "young needs scan" && !got.NeedsCandidateScan {
				t.Fatal("expected NeedsCandidateScan")
			}
		})
	}
}

func TestInWindow(t *testing.T) {
	at := func(h, m int) time.Time {
		return time.Date(2026, 12, 22, h, m, 30, 0, time.UTC)
	}
	cases := []struct {
		name    string
		window  string
		now     time.Time
		want    bool
		wantErr bool
	}{
		{"empty always", "", at(3, 0), true, false},
		{"inside", "09:00-17:00", at(12, 0), true, false},
		{"start inclusive", "09:00-17:00", at(9, 0), true, false},
		{"end inclusive", "09:00-17:00", at(17, 0), true, false},
		{"before", "09:00-17:00", at(8, 59), false, false},
		{"after", "09:00-17:00", at(17, 1), false, false},
		{"wrap evening", "22:00-06:00", at(23, 0), true, false},
		{"wrap morning", "22:00-06:00", at(5, 0), true, false},
		{"wrap end inclusive", "22:00-06:00", at(6, 0), true, false},
		{"wrap outside", "22:00-06:00", at(12, 0), false, false},
		{"equal ends", "09:00-09:00", at(9, 0), false, true},
		{"one digit hour", "9:00-17:00", at(12, 0), false, true},
		{"missing colon", "0900-1700", at(12, 0), false, true},
		{"hour 24", "24:00-01:00", at(0, 30), false, true},
		{"minute 60", "09:60-17:00", at(12, 0), false, true},
		{"spaces", "09:00-17:00 ", at(12, 0), false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := InWindow(tc.window, tc.now)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("want error, got %v", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

func TestPatchOnly(t *testing.T) {
	cases := []struct {
		running, candidate string
		want               bool
	}{
		{"1.2.3", "1.2.4", true},
		{"v1.2.3", "v1.2.4", true},
		{"1.2.3-alpine", "1.2.4-alpine", true},
		{"1.2.3", "1.2.3", false},
		{"1.2.4", "1.2.3", false},
		{"1.2.3", "1.3.0", false},
		{"1.2.3", "2.2.4", false},
		{"1.2.3", "1.2.4-alpine", false},
		{"1.2.3-alpine", "1.2.4", false},
		{"01.2.3", "1.2.4", false},
		{"1.2.3", "1.2.04", false},
		{"latest", "1.2.4", false},
		{"", "1.2.4", false},
		{"1.2.3", "18446744073709551616", false},
		{"1.2.3", "1.2.18446744073709551615", true},
	}
	for _, tc := range cases {
		t.Run(tc.running+"->"+tc.candidate, func(t *testing.T) {
			if got := PatchOnly(tc.running, tc.candidate); got != tc.want {
				t.Fatalf("PatchOnly(%q,%q)=%v want %v", tc.running, tc.candidate, got, tc.want)
			}
		})
	}
}
