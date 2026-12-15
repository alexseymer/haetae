package docs_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// repoFile reads a file relative to the repository root. This package sits in test/docs.
func repoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

// TestPromiseIsEverywhere checks that the one promise sentence appears unchanged in every place that states it.
func TestPromiseIsEverywhere(t *testing.T) {
	promise := strings.TrimSpace(repoFile(t, "docs/promise.txt"))
	if promise == "" {
		t.Fatal("docs/promise.txt is empty")
	}
	if strings.Contains(promise, "\n") {
		t.Fatalf("docs/promise.txt must be one line, got %q", promise)
	}

	for _, rel := range []string{
		"README.md",
		"docs/.vitepress/theme/components/HeroSection.vue",
		"web/src/pages/Hosts.tsx",
	} {
		if !strings.Contains(repoFile(t, rel), promise) {
			t.Errorf("%s does not contain the promise from docs/promise.txt", rel)
		}
	}
}

// TestClaimsHaveEvidence checks that every row of the README claims table links to its evidence.
func TestClaimsHaveEvidence(t *testing.T) {
	readme := repoFile(t, "README.md")
	const start, end = "<!-- claims:start -->", "<!-- claims:end -->"
	si := strings.Index(readme, start)
	ei := strings.Index(readme, end)
	if si < 0 || ei < 0 || ei < si {
		t.Fatalf("README.md must contain %s and %s in that order", start, end)
	}

	var rows []string
	for _, line := range strings.Split(readme[si+len(start):ei], "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "|") {
			rows = append(rows, line)
		}
	}
	// First line is the header, second the separator; the rest are claims.
	if len(rows) < 3 {
		t.Fatalf("claims table has %d lines, want a header, a separator and at least one claim", len(rows))
	}
	for _, row := range rows[2:] {
		if !strings.Contains(row, "](") {
			t.Errorf("claim row has no evidence link: %s", row)
		}
	}
}
