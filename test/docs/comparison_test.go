package docs_test

import (
	"regexp"
	"strings"
	"testing"
)

// TestComparisonRowsHaveSources checks that every statement about another product on the comparison page
// has a source link and a "checked" date. Haetae's own column is exempt; empty cells and "—" are skipped.
func TestComparisonRowsHaveSources(t *testing.T) {
	page := repoFile(t, "docs/concepts/comparison.md")
	const start, end = "<!-- compare:start -->", "<!-- compare:end -->"
	si := strings.Index(page, start)
	ei := strings.Index(page, end)
	if si < 0 || ei < 0 || ei < si {
		t.Fatalf("docs/concepts/comparison.md must contain %s and %s in that order", start, end)
	}

	var rows [][]string
	for _, line := range strings.Split(page[si+len(start):ei], "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		rows = append(rows, cells)
	}
	if len(rows) < 3 {
		t.Fatalf("comparison table has %d lines, want a header, a separator and at least one row", len(rows))
	}

	header := rows[0]
	haetae := -1
	for i, h := range header {
		if h == "Haetae" {
			haetae = i
		}
	}
	if haetae < 0 {
		t.Fatalf("comparison table header has no Haetae column: %v", header)
	}

	separator := regexp.MustCompile(`^:?-+:?$`)
	checked := 0
	for _, cells := range rows[1:] {
		if separator.MatchString(cells[0]) {
			continue
		}
		if len(cells) != len(header) {
			t.Errorf("row %q has %d cells, header has %d", cells[0], len(cells), len(header))
			continue
		}
		for i, c := range cells {
			if i == 0 || i == haetae || c == "" || c == "—" {
				continue
			}
			checked++
			if !strings.Contains(c, "checked 20") || !strings.Contains(c, "](http") {
				t.Errorf("row %q, column %q: statement about another product has no source link and date: %s", cells[0], header[i], c)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no statements about other products were checked; the table is empty or mis-parsed")
	}
}
