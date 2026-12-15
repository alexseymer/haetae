package emailaddr

import (
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	tests := []struct {
		name   string
		in     string
		want   string
		wantOK bool
	}{
		{name: "valid", in: "alice@example.com", want: "alice@example.com", wantOK: true},
		{name: "surrounding space is trimmed", in: "  alice@example.com ", want: "alice@example.com", wantOK: true},
		{name: "display name", in: "Alice <alice@example.com>", wantOK: false},
		{name: "too long", in: strings.Repeat("a", 245) + "@example.com", wantOK: false},
		{name: "uppercase is lowercased", in: "Alice@Example.COM", want: "alice@example.com", wantOK: true},
		{name: "empty", in: "", wantOK: false},
		{name: "two addresses", in: "a@example.com, b@example.com", wantOK: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := Normalize(tt.in)
			if ok != tt.wantOK || got != tt.want {
				t.Fatalf("Normalize(%q) = %q, %v; want %q, %v", tt.in, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}
