package ci_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// test/ci -> repo root
	return filepath.Clean(filepath.Join(wd, "../.."))
}

// runChangedSuites feeds paths to the script. With nul it uses -z and NUL
// separators, which is how CI calls it (safe for any file name).
func runChangedSuites(t *testing.T, paths []string, nul bool) []string {
	t.Helper()
	script := filepath.Join(repoRoot(t), "scripts/changed-suites.sh")
	args := []string{script}
	in := strings.Join(paths, "\n") + "\n"
	if nul {
		args = append(args, "-z")
		in = strings.Join(paths, "\x00") + "\x00"
	}
	cmd := exec.Command("bash", args...)
	cmd.Stdin = strings.NewReader(in)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("changed-suites.sh: %v\nstderr: %s", err, errb.String())
	}
	s := strings.TrimSpace(out.String())
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func TestChangedSuites(t *testing.T) {
	cases := []struct {
		name  string
		files []string
		want  []string
	}{
		{"docs only", []string{"docs/contributors/release.md", "README.md"}, nil},
		{"web alone runs e2e only", []string{"web/src/App.tsx"}, []string{"test-e2e"}},
		{"deploy package", []string{"internal/deploys/apply.go"}, []string{"test-deploy", "test-alerts"}},
		{"alerts and chat", []string{"internal/alerts/rule.go", "internal/chat/telegram.go"}, []string{"test-alerts"}},
		{"scan path", []string{"internal/vuln/match.go", "cmd/haetae-inventory/main.go"}, []string{"test-alerts", "test-security"}},
		{"store carries scan state", []string{"internal/store/operator.go"}, []string{"test-alerts", "test-security"}},
		{"gateway carries scan state", []string{"internal/gateway/gateway.go"}, []string{"test-alerts", "test-security"}},
		{"operator and redact", []string{"internal/operator/ask.go", "internal/redact/redact.go"}, []string{"test-alerts", "test-operator"}},
		{"go.mod pins the scanner", []string{"go.mod"}, []string{"test-alerts", "test-security"}},
		{"go.sum pins the scanner", []string{"go.sum"}, []string{"test-alerts", "test-security"}},
		{"proto contract floor", []string{"proto/haetae/agent/v1/agent.proto"}, []string{"test-alerts"}},
		{"multiple suites", []string{"web/index.html", "test/security/security_test.go"}, []string{"test-e2e", "test-alerts", "test-security"}},
		{"suite harness only", []string{"test/deploy/harness_test.go"}, []string{"test-deploy", "test-alerts"}},
		{"ci scripts and workflows are never skipped", []string{"scripts/changed-suites.sh", ".github/workflows/ci.yml"}, []string{"test-alerts"}},
		{"the filter's own test", []string{"test/ci/changed_suites_test.go"}, []string{"test-alerts"}},
		{"deploy files", []string{"deploy/compose.yaml", "Dockerfile.release"}, []string{"test-alerts"}},
		{"unknown top level path is not skipped", []string{"newdir/file.txt"}, []string{"test-alerts"}},
	}
	for _, tc := range cases {
		for _, nul := range []bool{false, true} {
			name := tc.name
			if nul {
				name += " (-z)"
			}
			t.Run(name, func(t *testing.T) {
				got := runChangedSuites(t, tc.files, nul)
				if !reflect.DeepEqual(got, tc.want) {
					t.Fatalf("got %v, want %v", got, tc.want)
				}
			})
		}
	}
}

// File names that git would quote on the default output must still match when
// read NUL-separated.
func TestChangedSuitesOddNames(t *testing.T) {
	cases := []struct {
		name  string
		files []string
		want  []string
	}{
		{"non-ascii", []string{"internal/alerts/é.go"}, []string{"test-alerts"}},
		{"space", []string{"internal/vuln/a b.go"}, []string{"test-alerts", "test-security"}},
		{"newline in name", []string{"internal/vuln/a\nb.go"}, []string{"test-alerts", "test-security"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := runChangedSuites(t, tc.files, true)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
