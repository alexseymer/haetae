package ci_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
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

func runChangedSuites(t *testing.T, paths []string) []string {
	t.Helper()
	script := filepath.Join(repoRoot(t), "scripts/changed-suites.sh")
	cmd := exec.Command("bash", script)
	cmd.Stdin = strings.NewReader(strings.Join(paths, "\n") + "\n")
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
		{
			name:  "docs only",
			files: []string{"docs/contributors/release.md", "README.md"},
			want:  nil,
		},
		{
			name:  "web triggers e2e",
			files: []string{"web/src/App.tsx"},
			want:  []string{"test-e2e"},
		},
		{
			name:  "deploy package",
			files: []string{"internal/deploys/apply.go"},
			want:  []string{"test-deploy", "test-alerts"},
		},
		{
			name:  "alerts and chat",
			files: []string{"internal/alerts/rule.go", "internal/chat/telegram.go"},
			want:  []string{"test-alerts"},
		},
		{
			name:  "security vuln path",
			files: []string{"internal/vuln/match.go", "cmd/haetae-inventory/main.go"},
			want:  []string{"test-alerts", "test-security"},
		},
		{
			name:  "operator and redact",
			files: []string{"internal/operator/ask.go", "internal/redact/redact.go"},
			want:  []string{"test-alerts", "test-operator"},
		},
		{
			name:  "core path floor",
			files: []string{"internal/store/operator.go"},
			want:  []string{"test-alerts"},
		},
		{
			name:  "dependency bump floor",
			files: []string{"go.mod", "go.sum"},
			want:  []string{"test-alerts"},
		},
		{
			name:  "proto contract floor",
			files: []string{"proto/haetae/agent/v1/agent.proto"},
			want:  []string{"test-alerts"},
		},
		{
			name:  "multiple suites",
			files: []string{"web/index.html", "test/security/security_test.go"},
			want:  []string{"test-e2e", "test-security"},
		},
		{
			name:  "suite harness only",
			files: []string{"test/deploy/harness_test.go"},
			want:  []string{"test-deploy"},
		},
		{
			name:  "ci scripts alone",
			files: []string{"scripts/changed-suites.sh", ".github/workflows/ci.yml"},
			want:  nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := runChangedSuites(t, tc.files)
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("got %v, want %v", got, tc.want)
				}
			}
		})
	}
}
