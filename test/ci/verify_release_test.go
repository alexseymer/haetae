package ci_test

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const goodImage = "ghcr.io/alexseymer/haetae-server@sha256:" +
	"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// stubBin writes executable stubs for cosign and gh into dir. cosign records its
// arguments; gh copies the fixture directory into the --dir it is given.
func stubBin(t *testing.T, dir, fixture, argsFile string) {
	t.Helper()
	cosign := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\nexit 0\n"
	gh := "#!/bin/sh\nwhile [ $# -gt 0 ]; do [ \"$1\" = --dir ] && d=\"$2\"; shift; done\ncp " + fixture + "/* \"$d\"/\n"
	for name, body := range map[string]string{"cosign": cosign, "gh": gh} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// release builds a fixture release: the files and a SHA256SUMS that lists them.
func release(t *testing.T, files map[string]string, listed []string) string {
	t.Helper()
	dir := t.TempDir()
	var sums strings.Builder
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range listed {
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256([]byte(files[name])), name)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func runVerify(t *testing.T, image, version, fixture string) (string, string, error) {
	t.Helper()
	bin := t.TempDir()
	args := filepath.Join(t.TempDir(), "cosign-args")
	stubBin(t, bin, fixture, args)
	cmd := exec.Command("bash", filepath.Join(repoRoot(t), "scripts/verify-release.sh"), image, version)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	recorded, _ := os.ReadFile(args)
	return string(out), string(recorded), err
}

func TestVerifyReleaseOK(t *testing.T) {
	files := map[string]string{"haetae-agent-linux-amd64": "a", "haetae-server-linux-amd64": "b"}
	fx := release(t, files, []string{"haetae-agent-linux-amd64", "haetae-server-linux-amd64"})
	out, args, err := runVerify(t, goodImage, "0.9.0-rc1", fx)
	if err != nil {
		t.Fatalf("expected success: %v\n%s", err, out)
	}
	// The identity is the release workflow on exactly this tag, anchored, dots escaped.
	want := `^https://github\.com/alexseymer/haetae/\.github/workflows/release\.yml@refs/tags/v0\.9\.0-rc1$`
	if !strings.Contains(args, want) {
		t.Fatalf("cosign identity regexp missing or too loose:\n%s", args)
	}
	if !strings.Contains(args, "https://token.actions.githubusercontent.com") {
		t.Fatalf("OIDC issuer missing:\n%s", args)
	}
}

func TestVerifyReleaseRejects(t *testing.T) {
	files := map[string]string{"haetae-agent-linux-amd64": "a", "haetae-server-linux-amd64": "b", "haetae-evil-linux-amd64": "x"}
	cases := []struct {
		name    string
		image   string
		version string
		listed  []string
		files   map[string]string
		code    int // expected exit code
	}{
		{"extra asset nobody checksummed", goodImage, "0.9.0", []string{"haetae-agent-linux-amd64", "haetae-server-linux-amd64"}, files, 1},
		{"SHA256SUMS lists a missing file", goodImage, "0.9.0", []string{"haetae-agent-linux-amd64", "haetae-server-linux-amd64", "haetae-ghost-linux-amd64"}, map[string]string{"haetae-agent-linux-amd64": "a", "haetae-server-linux-amd64": "b", "haetae-ghost-linux-amd64": "g"}, 1},
		{"image of another registry", "ghcr.io/evil/x@sha256:" + strings.Repeat("a", 64), "0.9.0", nil, nil, 2},
		{"image by tag, not digest", "ghcr.io/alexseymer/haetae-server:latest", "0.9.0", nil, nil, 2},
		{"version with shell characters", goodImage, "1.2.3;id", nil, nil, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := t.TempDir()
			if tc.files != nil {
				fx = release(t, tc.files, tc.listed)
				if tc.name == "SHA256SUMS lists a missing file" {
					_ = os.Remove(filepath.Join(fx, "haetae-ghost-linux-amd64"))
				}
			}
			out, _, err := runVerify(t, tc.image, tc.version, fx)
			var ee *exec.ExitError
			if err == nil || !errors.As(err, &ee) || ee.ExitCode() != tc.code {
				t.Fatalf("want exit %d, got %v\n%s", tc.code, err, out)
			}
		})
	}
}
