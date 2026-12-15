//go:build selfhost

package selfhost

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const backupMemberEmail = "member@example.com"

// TestBackupAndRestore installs server A with data, backs up its database and
// data volume, installs server B from scratch, restores A's backup into B and
// checks that B serves A's organisation, users and certificate authority.
// Both servers run in their own directories and Compose projects; cleanup
// removes only those projects.
func TestBackupAndRestore(t *testing.T) {
	skipWithoutDocker(t)
	root := repoRoot(t)
	ensureDevImage(t, root)
	script := filepath.Join(root, "deploy", "install-server.sh")
	backupDir := t.TempDir()

	// Server A: create data.
	dirA := t.TempDir()
	projA := fmt.Sprintf("haetae-bk-a-%d", time.Now().UnixNano())
	t.Cleanup(func() { composeDownOwn(dirA, projA) })
	webA, gwA := freePort(t), freePort(t)
	outA := runInstall(t, script, dirA, projA, webA, gwA)
	urlA, codeA := parseInstallOutput(t, outA)
	cA := insecureClient(t)
	if status, _, body := apiDo(t, cA, http.MethodPost, urlA+"/api/setup", map[string]string{
		"setupCode": codeA, "orgName": "Backup Org", "email": testEmail, "password": testPassword,
	}); status != http.StatusCreated {
		t.Fatalf("setup on A: %d %s", status, body)
	}
	cA2 := insecureClient(t)
	if status, _, body := apiDo(t, cA2, http.MethodPost, urlA+"/api/login", map[string]string{
		"email": testEmail, "password": testPassword,
	}); status != http.StatusOK {
		t.Fatalf("login on A: %d %s", status, body)
	}
	if status, _, body := apiDo(t, cA2, http.MethodPost, urlA+"/api/users", map[string]string{
		"email": backupMemberEmail, "password": testPassword, "role": "member",
	}); status != http.StatusCreated {
		t.Fatalf("create user on A: %d %s", status, body)
	}
	pinA := enrolmentCAPin(t, cA2, urlA)

	// Backup: database dump and data volume (it holds the CA).
	dumpPath := filepath.Join(backupDir, "haetae.dump")
	dump, err := os.Create(dumpPath)
	if err != nil {
		t.Fatal(err)
	}
	composeRun(t, dirA, projA, nil, dump, "exec", "-T", "db", "pg_dump", "-U", "haetae", "-Fc", "haetae")
	if err := dump.Close(); err != nil {
		t.Fatal(err)
	}
	volA := dataVolume(t, dirA, projA)
	run(t, "docker", "run", "--rm", "-v", volA+":/data", "-v", backupDir+":/backup",
		"busybox:1.37", "tar", "-C", "/data", "-cf", "/backup/data.tar", ".")

	// Server B: install from scratch in its own directory and project.
	dirB := t.TempDir()
	projB := fmt.Sprintf("haetae-bk-b-%d", time.Now().UnixNano())
	t.Cleanup(func() { composeDownOwn(dirB, projB) })
	webB, gwB := freePort(t), freePort(t)
	outB := runInstall(t, script, dirB, projB, webB, gwB)
	urlB, _ := parseInstallOutput(t, outB)
	volB := dataVolume(t, dirB, projB)
	composeOutput(t, dirB, projB, "stop", "server")

	// Restore: data volume first (replace B's own files), then the database.
	run(t, "docker", "run", "--rm", "-v", volB+":/data", "-v", backupDir+":/backup",
		"busybox:1.37", "sh", "-c", "cd /data && rm -rf ./* ./.[!.]* ./..?* 2>/dev/null; tar -C /data -xf /backup/data.tar")
	in, err := os.Open(dumpPath)
	if err != nil {
		t.Fatal(err)
	}
	// Drop and create the database again: pg_restore --clean fails on the
	// partitioned metrics tables ("cannot drop inherited constraint").
	composeRun(t, dirB, projB, nil, nil, "exec", "-T", "db", "psql", "-U", "haetae", "-d", "postgres", "-c", "DROP DATABASE haetae WITH (FORCE)")
	composeRun(t, dirB, projB, nil, nil, "exec", "-T", "db", "psql", "-U", "haetae", "-d", "postgres", "-c", "CREATE DATABASE haetae")
	composeRun(t, dirB, projB, in, nil, "exec", "-T", "db", "pg_restore", "-U", "haetae", "-d", "haetae", "--no-owner")
	if err := in.Close(); err != nil {
		t.Fatal(err)
	}
	composeOutput(t, dirB, projB, "up", "-d", "server")
	waitHealthy(t, urlB+"/healthz")

	// B serves A's data: same administrator, same user, same CA.
	cB := insecureClient(t)
	if status, _, body := apiDo(t, cB, http.MethodPost, urlB+"/api/login", map[string]string{
		"email": testEmail, "password": testPassword,
	}); status != http.StatusOK {
		t.Fatalf("login on restored B: %d %s", status, body)
	}
	status, _, body := apiDo(t, cB, http.MethodGet, urlB+"/api/users", nil)
	if status != http.StatusOK {
		t.Fatalf("list users on B: %d %s", status, body)
	}
	if !strings.Contains(string(body), backupMemberEmail) {
		t.Fatalf("restored B lacks user %s: %s", backupMemberEmail, body)
	}
	pinB := enrolmentCAPin(t, cB, urlB)
	if pinB != pinA {
		t.Fatalf("CA pin on restored B = %q, want A's %q", pinB, pinA)
	}
	logs := composeOutput(t, dirB, projB, "logs", "server")
	if strings.Contains(logs, "level=ERROR") {
		t.Fatalf("restored B logs contain level=ERROR:\n%s", logs)
	}
}

// composeDownOwn removes one Compose project and its volumes, the way
// TestSelfHostedInstall does.
func composeDownOwn(dir, project string) {
	down := exec.Command("docker", "compose", "--project-directory", dir, "-f", filepath.Join(dir, "compose.yaml"), "down", "-v")
	down.Env = append(os.Environ(), "COMPOSE_PROJECT_NAME="+project)
	_ = down.Run()
}

// composeRun runs a Compose command with optional stdin and stdout, for
// binary streams that composeOutput cannot carry.
func composeRun(t *testing.T, dir, project string, stdin *os.File, stdout *os.File, args ...string) {
	t.Helper()
	a := append([]string{"compose", "--project-directory", dir, "-f", filepath.Join(dir, "compose.yaml")}, args...)
	cmd := exec.Command("docker", a...)
	cmd.Env = append(os.Environ(), "COMPOSE_PROJECT_NAME="+project)
	if stdin != nil {
		cmd.Stdin = stdin
	}
	if stdout != nil {
		cmd.Stdout = stdout
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("docker compose %v: %v\n%s", args, err, stderr.String())
	}
}

// dataVolume returns the name of the volume that the server container mounts
// at /var/lib/haetae, so the test never creates a volume by guessing its name.
func dataVolume(t *testing.T, dir, project string) string {
	t.Helper()
	id := strings.TrimSpace(composeOutput(t, dir, project, "ps", "-a", "-q", "server"))
	if id == "" {
		t.Fatal("no server container")
	}
	name := strings.TrimSpace(run(t, "docker", "inspect", "-f",
		`{{range .Mounts}}{{if eq .Destination "/var/lib/haetae"}}{{.Name}}{{end}}{{end}}`, id))
	if name == "" {
		t.Fatal("server container has no data volume")
	}
	return name
}

// enrolmentCAPin creates an enrolment token and returns the CA pin from the
// command it prints, as an enrolling host would see it.
func enrolmentCAPin(t *testing.T, c *http.Client, base string) string {
	t.Helper()
	status, _, body := apiDo(t, c, http.MethodPost, base+"/api/hosts/enrollment", map[string]any{
		"name": "backup-check", "ttlHours": 1,
	})
	if status != http.StatusCreated {
		t.Fatalf("enrolment token: %d %s", status, body)
	}
	var out struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`--ca-pin '([^']+)'`).FindStringSubmatch(out.Command)
	if m == nil {
		t.Fatalf("no --ca-pin in enrolment command: %q", out.Command)
	}
	return m[1]
}

// waitHealthy polls an HTTPS health endpoint until it answers 200.
func waitHealthy(t *testing.T, url string) {
	t.Helper()
	c := insecureClient(t)
	deadline := time.Now().Add(180 * time.Second)
	for time.Now().Before(deadline) {
		// A plain GET: apiDo fails the test on a transport error, and the server
		// refuses connections for a while after it starts.
		if resp, err := c.Get(url); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("%s not healthy after 180s", url)
}
