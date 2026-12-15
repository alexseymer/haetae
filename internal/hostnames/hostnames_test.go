package hostnames

import (
	"strings"
	"testing"
)

func TestValid(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want bool
	}{
		{"empty", "", false},
		{"one letter", "a", true},
		{"digits, dots, dashes and underscores", "hel1-prod.example_1", true},
		{"63 characters", strings.Repeat("a", 63), true},
		{"64 characters", strings.Repeat("a", 64), false},
		{"leading dot", ".host", false},
		{"leading dash", "-host", false},
		{"leading underscore", "_host", false},
		{"unicode letter", "hëst", false},
		{"unicode digit form", "host١", false},
		{"space", "my host", false},
		{"slash", "a/b", false},
		{"trailing newline", "host\n", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Valid(c.in); got != c.want {
				t.Fatalf("Valid(%q) = %v, want %v", c.in, got, c.want)
			}
		})
	}
}
