package deploy_test

import (
	"encoding/json"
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
	if !strings.Contains(block, "pids_limit:") {
		t.Error("signal service missing pids_limit")
	}
	if !strings.Contains(block, "signal:/var/lib/signal-cli") {
		t.Error("signal service missing named volume mount")
	}
	if regexp.MustCompile(`(?m)^\s+internal:\s*true\s*$`).MatchString(block) {
		t.Error("signal network must not be internal (egress required)")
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
	if !strings.Contains(c, "\nnetworks:\n") {
		t.Error("compose must declare networks")
	}
	if !regexp.MustCompile(`(?m)^  backend:\s*$`).MatchString(c) || !regexp.MustCompile(`(?m)^  signal:\s*$`).MatchString(c[strings.Index(c, "\nnetworks:\n"):]) {
		t.Error("networks backend and signal must be declared")
	}
}

func TestInstallServerComposeMatchesFile(t *testing.T) {
	root := repoRoot(t)
	want, err := os.ReadFile(filepath.Join(root, "deploy", "compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(filepath.Join(root, "deploy", "install-server.sh"))
	if err != nil {
		t.Fatal(err)
	}
	const start = "cat >\"$HAETAE_DIR/compose.yaml\" <<'COMPOSE'\n"
	s := string(script)
	i := strings.Index(s, start)
	if i < 0 {
		t.Fatal("install-server.sh: compose heredoc start not found")
	}
	rest := s[i+len(start):]
	j := strings.Index(rest, "\nCOMPOSE\n")
	if j < 0 {
		t.Fatal("install-server.sh: compose heredoc end not found")
	}
	// Include the newline that terminates the last heredoc line.
	got := rest[:j+1]
	if got != string(want) {
		t.Fatalf("install-server.sh heredoc differs from deploy/compose.yaml (%d vs %d bytes)", len(got), len(want))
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

	cmd = exec.Command("docker", "compose", "--project-directory", dir, "--env-file", envPath, "-f", composePath, "--profile", "signal", "config", "--format", "json")
	cmd.Env = append(os.Environ(), "HAETAE_DB_PASSWORD=test-password-not-secret")
	out, err = cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("compose config --format json: %v\n%s", err, out)
	}

	var cfg struct {
		Services map[string]struct {
			Profiles    []string       `json:"profiles"`
			Image       string         `json:"image"`
			Ports       []any          `json:"ports"`
			CapDrop     []string       `json:"cap_drop"`
			SecurityOpt []string       `json:"security_opt"`
			Networks    map[string]any `json:"networks"`
		} `json:"services"`
		Networks map[string]any `json:"networks"`
	}
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatalf("parse compose json: %v\n%s", err, out)
	}

	sig, ok := cfg.Services["signal"]
	if !ok {
		t.Fatal("json config missing signal service")
	}
	hasProfile := false
	for _, p := range sig.Profiles {
		if p == "signal" {
			hasProfile = true
			break
		}
	}
	if !hasProfile {
		t.Fatalf("signal profiles = %#v, want signal", sig.Profiles)
	}
	if len(sig.Ports) > 0 {
		t.Fatalf("signal must not publish ports: %#v", sig.Ports)
	}
	if !containsFold(sig.CapDrop, "ALL") {
		t.Fatalf("signal cap_drop = %#v, want ALL", sig.CapDrop)
	}
	if !hasNoNewPrivileges(sig.SecurityOpt) {
		t.Fatalf("signal security_opt = %#v, want no-new-privileges", sig.SecurityOpt)
	}
	if !regexp.MustCompile(`@sha256:[0-9a-f]{64}$`).MatchString(sig.Image) {
		t.Fatalf("signal image not pinned by digest: %q", sig.Image)
	}

	db, ok := cfg.Services["db"]
	if !ok {
		t.Fatal("json config missing db service")
	}
	dbNets := networkNames(db.Networks)
	sigNets := networkNames(sig.Networks)
	if len(sigNets) == 0 {
		t.Fatal("signal has no networks")
	}
	for _, n := range sigNets {
		for _, d := range dbNets {
			if n == d {
				t.Fatalf("signal shares db network %q (signal=%v db=%v)", n, sigNets, dbNets)
			}
		}
	}
	if _, ok := cfg.Networks["backend"]; !ok {
		t.Fatal("missing backend network")
	}
	if _, ok := cfg.Networks["signal"]; !ok {
		t.Fatal("missing signal network")
	}
}

func networkNames(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func containsFold(ss []string, want string) bool {
	for _, s := range ss {
		if strings.EqualFold(s, want) {
			return true
		}
	}
	return false
}

func hasNoNewPrivileges(opts []string) bool {
	for _, o := range opts {
		o = strings.ToLower(strings.TrimSpace(o))
		if o == "no-new-privileges:true" || o == "no-new-privileges" {
			return true
		}
	}
	return false
}
