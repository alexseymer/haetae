package scan

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClipError(t *testing.T) {
	const sep = " ... "
	const cause = "no space left on device"
	// Head budget is (maxErrorLen-len(sep))/3 == 169; the tail gets the rest (338).
	const headN = 169
	const tailN = 338

	diskFull := "inventory: resolve source: docker: unable to save image to tar: write /var/lib/haetae-agent/scan-tmp/haetae-inventory-3532830104/stereoscope-" +
		strings.Repeat("p", 400) + ": " + cause
	asciiIn := strings.Repeat("a", headN) + strings.Repeat("b", 80) + strings.Repeat("c", tailN)
	asciiWant := strings.Repeat("a", headN) + sep + strings.Repeat("c", tailN)
	// 168 ASCII bytes leave one byte of head budget, not enough for "ü" (2 bytes)
	// or "🙂" (4 bytes). The same shortfall is at the tail budget boundary.
	splitIn := strings.Repeat("a", 168) + "ü" + strings.Repeat("m", 400) + "ü" + strings.Repeat("z", 337)
	emojiIn := strings.Repeat("a", 168) + "🙂" + strings.Repeat("m", 200) + "🙂" + strings.Repeat("z", 337)
	// 84 "ü" fill 168 bytes; the next rune does not fit in the 169-byte head.
	// 169 "ü" fill the 338-byte tail exactly.
	umlautIn := strings.Repeat("ü", 300)
	umlautWant := strings.Repeat("ü", 84) + sep + strings.Repeat("ü", 169)
	keptRune := strings.Repeat("a", 167) + "ü" + strings.Repeat("m", 400) + "ü"

	tests := []struct {
		name   string
		in     string
		exact  bool
		want   string
		prefix string
		suffix string
	}{
		{name: "short", in: "scan failed", exact: true, want: "scan failed"},
		{name: "trim", in: "  scan failed  ", exact: true, want: "scan failed"},
		{name: "blank", in: " \n\t ", exact: true, want: ""},
		{name: "short multibyte", in: "fehlgeschlagen: ü", exact: true, want: "fehlgeschlagen: ü"},
		{name: "keeps short separator", in: "a ... b", exact: true, want: "a ... b"},
		{name: "exact limit", in: strings.Repeat("a", maxErrorLen), exact: true, want: strings.Repeat("a", maxErrorLen)},
		{name: "under limit", in: strings.Repeat("b", maxErrorLen-1), exact: true, want: strings.Repeat("b", maxErrorLen-1)},
		{name: "ascii thirds", in: asciiIn, exact: true, want: asciiWant},
		{name: "umlaut boundary", in: umlautIn, exact: true, want: umlautWant},
		{name: "disk full", in: diskFull, prefix: "inventory: resolve source:", suffix: cause},
		{name: "rune boundary", in: splitIn, prefix: strings.Repeat("a", 168), suffix: strings.Repeat("z", 337)},
		{name: "emoji boundary", in: emojiIn, prefix: strings.Repeat("a", 168), suffix: strings.Repeat("z", 337)},
		{name: "keeps whole rune", in: keptRune, prefix: strings.Repeat("a", 167) + "ü", suffix: "ü"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := clipError(tc.in)
			if len(got) > maxErrorLen {
				t.Fatalf("len %d, want <= %d", len(got), maxErrorLen)
			}
			if !utf8.ValidString(got) {
				t.Fatalf("invalid UTF-8: %q", got)
			}
			trimmed := strings.TrimSpace(tc.in)
			if len(trimmed) <= maxErrorLen {
				if got != trimmed {
					t.Fatalf("got %q, want %q", got, trimmed)
				}
				return
			}
			if tc.suffix == cause && strings.HasSuffix(trimmed[:maxErrorLen], cause) {
				t.Fatal("fixture does not hide the cause past the old clip point")
			}
			if got == trimmed[:maxErrorLen] {
				t.Fatal("kept only the head")
			}
			if !strings.Contains(got, sep) {
				t.Fatalf("missing separator: %q", got)
			}
			if tc.exact && got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if tc.prefix != "" && !strings.HasPrefix(got, tc.prefix) {
				t.Fatalf("prefix = %q, want %q", got, tc.prefix)
			}
			if tc.suffix != "" && !strings.HasSuffix(got, tc.suffix) {
				t.Fatalf("suffix = %q, want %q", got, tc.suffix)
			}
			if tc.name == "rune boundary" && strings.Contains(got, "ü") {
				t.Fatalf("split a rune: %q", got)
			}
			if tc.name == "emoji boundary" && strings.Contains(got, "🙂") {
				t.Fatalf("split a rune: %q", got)
			}
		})
	}
}
