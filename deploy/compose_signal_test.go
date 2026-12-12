package deploy_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// deploy/ is at the repo root.
	return filepath.Dir(wd)
}

func TestSignalProfileInCompose(t *testing.T) {
	root := repoRoot(t)
	b, err := os.ReadFile(filepath.Join(root, "deploy", "compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	c := string(b)

	if !strings.Contains(c, `profiles: ["signal"]`) {
		t.Error("signal service missing profiles: [\"signal\"]")
	}
	if !strings.Contains(c, "ghcr.io/asamk/signal-cli:") {
		t.Error("signal service missing asamk/signal-cli image")
	}
	digestRe := regexp.MustCompile(`ghcr\.io/asamk/signal-cli:[^\s]+@sha256:[0-9a-f]{64}`)
	if !digestRe.MatchString(c) {
		t.Error("signal image must be pinned by sha256 digest")
	}

	// Extract the signal service block (from "  signal:" to next top-level key or volumes).
	idx := strings.Index(c, "\n  signal:\n")
	if idx < 0 {
		t.Fatal("signal service not found")
	}
	rest := c[idx+1:]
	end := strings.Index(rest, "\nvolumes:\n")
	if end < 0 {
		t.Fatal("volumes section not found after signal")
	}
	block := rest[:end]
	if regexp.MustCompile(`(?m)^\s+ports:\s*$`).MatchString(block) {
		t.Error("signal service must not publish host ports")
	}
	if !strings.Contains(block, "mem_limit:") {
		t.Error("signal service missing mem_limit")
	}
	if !strings.Contains(block, "signal:/var/lib/signal-cli") {
		t.Error("signal service missing named volume mount")
	}
	if !strings.Contains(c, "\n  signal:\n") || !strings.Contains(c, "\nvolumes:\n") {
		t.Error("signal volume declaration expected under volumes")
	}
	// volumes section should declare signal:
	volIdx := strings.Index(c, "\nvolumes:\n")
	vols := c[volIdx:]
	if !regexp.MustCompile(`(?m)^  signal:\s*$`).MatchString(vols) {
		t.Error("named volume 'signal' not declared")
	}
}

func TestSignalProfileListedByCompose(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not installed")
	}
	if err := exec.Command("docker", "compose", "version").Run(); err != nil {
		t.Skip("docker compose not available")
	}
	root := repoRoot(t)
	dir := t.TempDir()
	composeSrc, err := os.ReadFile(filepath.Join(root, "deploy", "compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	composePath := filepath.Join(dir, "compose.yaml")
	if err := os.WriteFile(composePath, composeSrc, 0o644); err != nil {
		t.Fatal(err)
	}
	// Minimal env so `compose config` can interpolate required vars.
	envPath := filepath.Join(dir, ".env")
	env := strings.Join([]string{
		"HAETAE_IMAGE=haetae-server:test",
		"HAETAE_HOST=127.0.0.1",
		"HAETAE_WEB_PORT=8080",
		"HAETAE_GATEWAY_PORT=8443",
		"HAETAE_DB_PASSWORD=test-password-not-secret",
	}, "\n") + "\n"
	if err := os.WriteFile(envPath, []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "haetae.env"), []byte("# empty\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("docker", "compose", "--project-directory", dir, "--env-file", envPath, "-f", composePath, "config", "--profiles")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("compose config --profiles: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "signal") {
		t.Fatalf("profiles output missing signal:\n%s", out)
	}

	// With the profile enabled, the signal service still has no published ports.
	cmd = exec.Command("docker", "compose", "--project-directory", dir, "--env-file", envPath, "-f", composePath, "--profile", "signal", "config")
	out, err = cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("compose config --profile signal: %v\n%s", err, out)
	}
	cfg := string(out)
	// Find published ports under the signal service in the rendered config.
	sigIdx := strings.Index(cfg, "signal:")
	if sigIdx < 0 {
		t.Fatalf("rendered config missing signal service:\n%s", cfg)
	}
	// Rough slice: from signal: to the next service at the same indent, or end.
	slice := cfg[sigIdx:]
	if i := strings.Index(slice[1:], "\n  "); i >= 0 {
		// keep going; look for ports: with a published value near signal
	}
	portBlock := regexp.MustCompile(`(?s)signal:.*?ports:\s*\n(?:\s+-\s+.+\n)+`)
	if portBlock.MatchString(slice) {
		// Allow only if ports is empty list; reject non-empty published ports.
		m := portBlock.FindString(slice)
		if strings.Contains(m, ":") && !strings.Contains(m, "ports: []") {
			t.Fatalf("signal service publishes ports in rendered config:\n%s", m)
		}
	}
}
