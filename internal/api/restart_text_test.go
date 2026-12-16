package api

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateRestartErrorAtRuneBoundary(t *testing.T) {
	// 299 ASCII bytes, then a 2-byte rune, so a 300-byte cut lands inside it.
	split := strings.Repeat("a", 299) + "äz"
	got := truncateBytes(split, 300)
	if !utf8.ValidString(got) {
		t.Fatalf("cut is not valid UTF-8: %q", got)
	}
	if got != strings.Repeat("a", 299) {
		t.Fatalf("got %q", got)
	}

	// A 4-byte rune with the limit three bytes into it.
	wide := strings.Repeat("b", 297) + "𠀋"
	got = truncateBytes(wide, 300)
	if !utf8.ValidString(got) || got != strings.Repeat("b", 297) {
		t.Fatalf("wide cut %q", got)
	}

	exact := strings.Repeat("a", 298) + "ä"
	if len(exact) != 300 {
		t.Fatalf("fixture length %d", len(exact))
	}
	if got := truncateBytes(exact, 300); got != exact {
		t.Fatalf("exact fit cut to %q", got)
	}
	if got := truncateBytes("ok", 300); got != "ok" {
		t.Fatalf("short string %q", got)
	}
}
