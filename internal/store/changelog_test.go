package store

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSanitizeChangelog(t *testing.T) {
	longSource := "https://example.com/" + strings.Repeat("a", 400)
	runeVersion := strings.Repeat("v", 299) + "é" + "tail"

	source, version := SanitizeChangelog("https://github.com/acme/app", "1.2.3")
	if source != "https://github.com/acme/app" || version != "1.2.3" {
		t.Fatalf("valid stored as %q %q", source, version)
	}

	source, version = SanitizeChangelog("http://example.com/app", "1.2.3")
	if source != "" || version != "1.2.3" {
		t.Fatalf("http source stored as %q version %q, want empty source", source, version)
	}

	source, version = SanitizeChangelog("https://user:pass@example.com/app", "1")
	if source != "" || version != "1" {
		t.Fatalf("userinfo stored as %q, version %q, want empty source and version 1", source, version)
	}

	source, version = SanitizeChangelog("javascript:alert(1)", "1")
	if source != "" || version != "1" {
		t.Fatalf("javascript source stored as %q, version %q, want empty source and version 1", source, version)
	}

	// A registry controls the labels: a control character (PostgreSQL refuses
	// NUL in text) empties the value; the other value stays.
	source, version = SanitizeChangelog("https://example.com/app", "1.2.3\x00")
	if source != "https://example.com/app" || version != "" {
		t.Fatalf("NUL version: source %q version %q, want the source and an empty version", source, version)
	}
	source, version = SanitizeChangelog("https://example.com/a\nb", "1.0")
	if source != "" || version != "1.0" {
		t.Fatalf("newline source: source %q version %q, want an empty source and version 1.0", source, version)
	}

	source, version = SanitizeChangelog(longSource, runeVersion)
	if source != longSource[:maxChangelogBytes] {
		t.Fatalf("over-long source len=%d %q", len(source), source)
	}
	if version != strings.Repeat("v", 299) {
		t.Fatalf("over-long version = %q", version)
	}
	if len(source) > maxChangelogBytes || len(version) > maxChangelogBytes {
		t.Fatalf("over 300 bytes: source %d version %d", len(source), len(version))
	}
	if !utf8.ValidString(source) || !utf8.ValidString(version) {
		t.Fatal("cut split a rune")
	}
}
