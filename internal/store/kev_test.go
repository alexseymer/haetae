//go:build integration

package store_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/store/storetest"
)

func kevDate(t *testing.T, s string) time.Time {
	t.Helper()
	d, err := time.Parse("2006-01-02", s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func kevRows(t *testing.T, s *store.Store) map[string]string {
	t.Helper()
	rows, err := s.Pool().Query(context.Background(), `SELECT cve_id, date_added::text FROM kev_entries ORDER BY cve_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, date string
		if err := rows.Scan(&id, &date); err != nil {
			t.Fatal(err)
		}
		out[id] = date
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestReplaceKEVSwapsAndKeepsOldOnError(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	first := []store.KEVEntry{
		{CVEID: "CVE-2024-1111", DateAdded: kevDate(t, "2024-01-15")},
		{CVEID: "CVE-2024-2222", DateAdded: kevDate(t, "2024-02-02")},
	}
	if err := s.ReplaceKEV(ctx, first); err != nil {
		t.Fatal(err)
	}
	got := kevRows(t, s)
	if len(got) != 2 || got["CVE-2024-1111"] != "2024-01-15" || got["CVE-2024-2222"] != "2024-02-02" {
		t.Fatalf("after first replace: %v", got)
	}
	var stamps int
	if err := s.Pool().QueryRow(ctx, `SELECT count(DISTINCT updated_at) FROM kev_entries`).Scan(&stamps); err != nil {
		t.Fatal(err)
	}
	if stamps != 1 {
		t.Fatalf("updated_at values = %d, want one load time", stamps)
	}

	second := []store.KEVEntry{{CVEID: "CVE-2020-0001", DateAdded: kevDate(t, "2020-06-01")}}
	if err := s.ReplaceKEV(ctx, second); err != nil {
		t.Fatal(err)
	}
	got = kevRows(t, s)
	if len(got) != 1 || got["CVE-2020-0001"] != "2020-06-01" {
		t.Fatalf("after swap: %v", got)
	}

	err := s.ReplaceKEV(ctx, []store.KEVEntry{
		{CVEID: "CVE-2024-3333", DateAdded: kevDate(t, "2024-03-03")},
		{CVEID: "CVE-2024-3333", DateAdded: kevDate(t, "2024-03-04")},
	})
	if err == nil {
		t.Fatal("duplicate catalogue was accepted")
	}
	got = kevRows(t, s)
	if len(got) != 1 || got["CVE-2020-0001"] != "2020-06-01" {
		t.Fatalf("error path changed the catalogue: %v", got)
	}

	err = s.ReplaceKEV(ctx, nil)
	if err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty catalogue: %v", err)
	}
	got = kevRows(t, s)
	if len(got) != 1 || got["CVE-2020-0001"] != "2020-06-01" {
		t.Fatalf("empty catalogue changed the rows: %v", got)
	}

	known, err := s.KnownExploited(ctx, []string{"CVE-2020-0001", "GHSA-xxxx-yyyy-zzzz", "CVE-1999-0001"})
	if err != nil {
		t.Fatal(err)
	}
	if !known["CVE-2020-0001"] || known["GHSA-xxxx-yyyy-zzzz"] || known["CVE-1999-0001"] {
		t.Fatalf("known = %v", known)
	}
	other, err := s.ForOrg(uuid.New()).KnownExploited(ctx, []string{"CVE-2020-0001", "GHSA-xxxx-yyyy-zzzz"})
	if err != nil {
		t.Fatal(err)
	}
	if !other["CVE-2020-0001"] || other["GHSA-xxxx-yyyy-zzzz"] {
		t.Fatalf("other organisation saw %v", other)
	}

	if err := s.ForOrg(uuid.New()).ReplaceKEV(ctx, second); err == nil {
		t.Fatal("haetae_app was allowed to write the catalogue")
	}
	got = kevRows(t, s)
	if len(got) != 1 || got["CVE-2020-0001"] != "2020-06-01" {
		t.Fatalf("app role write changed the catalogue: %v", got)
	}
}

// A hostile, stale or cut-off file can hold a few valid rows. Replacing a
// large catalogue with it would turn every other CVE into "not exploited".
func TestReplaceKEVRefusesToShrinkALargeCatalogue(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	big := make([]store.KEVEntry, 0, 200)
	for i := 0; i < 200; i++ {
		big = append(big, store.KEVEntry{CVEID: fmt.Sprintf("CVE-2024-%04d", 1000+i), DateAdded: kevDate(t, "2024-01-15")})
	}
	if err := s.ReplaceKEV(ctx, big); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceKEV(ctx, big[:3]); err == nil {
		t.Fatal("a catalogue cut from 200 to 3 rows was accepted")
	}
	if got := kevRows(t, s); len(got) != 200 {
		t.Fatalf("the refused replace changed the catalogue: %d rows", len(got))
	}
	// A normal change, here a catalogue that lost a few entries, still applies.
	if err := s.ReplaceKEV(ctx, big[:150]); err != nil {
		t.Fatalf("a modest change was refused: %v", err)
	}
	if got := kevRows(t, s); len(got) != 150 {
		t.Fatalf("rows = %d, want 150", len(got))
	}
}
