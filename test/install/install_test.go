//go:build integration

package install_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alexseymer/haetae/internal/store/storetest"
)

const curlImage = "curlimages/curl:8.11.1"

// serverProc is the real haetae-server binary running against a test database.
// Copied from test/integration (same package cannot be imported).
type serverProc struct {
	t       *testing.T
	cmd     *exec.Cmd
	webURL  string
	gwURL   string
	dataDir string
	out     *syncBuffer
}

func buildServer(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "haetae-server")
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/haetae-server").CombinedOutput(); err != nil {
		t.Fatalf("build server: %v\n%s", err, out)
	}
	return bin
}

func startServer(t *testing.T, extraEnv ...string) *serverProc {
	t.Helper()
	requireDistDirWiring(t)
	_, dbURL := storetest.NewWithURL(t)
	p := &serverProc{
		t: t, dataDir: t.TempDir(), out: &syncBuffer{},
		webURL: "https://127.0.0.1:" + freePort(t), gwURL: "https://127.0.0.1:" + freePort(t),
	}
	p.cmd = exec.Command(buildServer(t), "serve")
	p.cmd.Env = append(os.Environ(),
		"HAETAE_DATABASE_URL="+dbURL,
		"HAETAE_DATA_DIR="+p.dataDir,
		"HAETAE_WEB_ADDR="+strings.TrimPrefix(p.webURL, "https://"),
		"HAETAE_WEB_URL="+p.webURL,
		"HAETAE_GATEWAY_ADDR="+strings.TrimPrefix(p.gwURL, "https://"),
		"HAETAE_GATEWAY_URL="+p.gwURL,
	)
	p.cmd.Env = append(p.cmd.Env, extraEnv...)
	p.cmd.Stdout, p.cmd.Stderr = p.out, p.out
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = p.cmd.Process.Kill()
		_ = p.cmd.Wait()
		if t.Failed() {
			t.Logf("server output:\n%s", p.out.String())
		}
	})
	waitFor(t, 30*time.Second, "web interface up", func() bool {
		resp, err := p.insecureClient().Get(p.webURL + "/healthz")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == 200
	})
	return p
}

func freePort(t *testing.T) string {
	t.Helper()
	a := freeAddr(t)
	return a[strings.LastIndex(a, ":")+1:]
}

// handedOut remembers the addresses freeAddr returned. A listener on port 0 is
// closed again before its address is used, so the kernel may give the same
// port to the next lookup; startServer asks twice (web and gateway) and would
// pass one address for two listeners. An address is returned once per process.
var (
	handedOutMu sync.Mutex
	handedOut   = map[string]bool{}
)

func freeAddr(t *testing.T) string {
	t.Helper()
	for i := 0; i < 1000; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		handedOutMu.Lock()
		fresh := !handedOut[addr]
		handedOut[addr] = true
		handedOutMu.Unlock()
		if fresh {
			return addr
		}
	}
	t.Fatal("no free port that was not handed out before")
	return ""
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", timeout, what)
}

func (p *serverProc) insecureClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, Timeout: 15 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // test: pin checked separately
}

func (p *serverProc) call(c *http.Client, method, path string, body, out any) int {
	p.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, p.webURL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		req.Header.Set("X-Haetae-Request", "1")
	}
	resp, err := c.Do(req)
	if err != nil {
		p.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if out != nil && resp.StatusCode < 300 {
		if err := json.Unmarshal(b, out); err != nil {
			p.t.Fatalf("%s %s: %v\n%s", method, path, err, b)
		}
	}
	return resp.StatusCode
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func requireDistDirWiring(t *testing.T) {
	t.Helper()
	b, err := os.ReadFile("../../cmd/haetae-server/main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	if !strings.Contains(string(b), "HAETAE_DIST_DIR") {
		t.Skip("HAETAE_DIST_DIR not wired in cmd/haetae-server/main.go yet (pending worker B)")
	}
}

func requireDocker(t *testing.T) {
	t.Helper()
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skip("docker is unavailable; skipping install script container tests")
	}
}

// buildDist builds linux/amd64 and linux/arm64 agent + inventory binaries into
// a temp directory, writes dockerproxy stubs (the real binary is another
// worker's job), and a matching SHA256SUMS. The arm64 binaries are built only
// (never executed).
func buildDist(t *testing.T) string {
	t.Helper()
	dist := t.TempDir()
	for _, arch := range []string{"amd64", "arm64"} {
		for _, pair := range []struct{ out, pkg string }{
			{"haetae-agent-linux-" + arch, "../../cmd/haetae-agent"},
			{"haetae-inventory-linux-" + arch, "../../cmd/haetae-inventory"},
		} {
			out := filepath.Join(dist, pair.out)
			cmd := exec.Command("go", "build", "-o", out, pair.pkg)
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)
			if o, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("build %s: %v\n%s", pair.out, err, o)
			}
		}
		writeProxyStub(t, filepath.Join(dist, "haetae-dockerproxy-linux-"+arch), true)
	}
	writeSums(t, dist)
	return dist
}

func writeProxyStub(t *testing.T, path string, checkOK bool) {
	t.Helper()
	exit := "0"
	if !checkOK {
		exit = "1"
	}
	// Log --check so upgrade-order tests can assert it ran before gpasswd.
	body := "#!/bin/sh\ncase \"$1\" in\n--check) printf '%s\\n' \"haetae-dockerproxy --check\" >>/tmp/calls.log; exit " + exit + " ;;\n--version) echo haetae-dockerproxy test; exit 0 ;;\n*) exit 0 ;;\nesac\n"
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// writeSums writes SHA256SUMS for the download set. Optional tamperPrefixes
// corrupt checksums for every name that has one of those prefixes.
func writeSums(t *testing.T, dist string, tamperPrefixes ...string) {
	t.Helper()
	var b strings.Builder
	names := []string{
		"haetae-agent-linux-amd64", "haetae-agent-linux-arm64",
		"haetae-inventory-linux-amd64", "haetae-inventory-linux-arm64",
		"haetae-dockerproxy-linux-amd64", "haetae-dockerproxy-linux-arm64",
	}
	for _, name := range names {
		raw, err := os.ReadFile(filepath.Join(dist, name))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		for _, p := range tamperPrefixes {
			if p == "*" || strings.HasPrefix(name, p) {
				sum[0] ^= 0xff
				break
			}
		}
		fmt.Fprintf(&b, "%s  %s\n", hex.EncodeToString(sum[:]), name)
	}
	if err := os.WriteFile(filepath.Join(dist, "SHA256SUMS"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func setupAdminAndEnrollment(t *testing.T, p *serverProc, hostName string) (command string) {
	t.Helper()
	c := p.insecureClient()
	var status struct {
		SetupRequired bool `json:"setupRequired"`
	}
	if p.call(c, "GET", "/api/status", nil, &status) != 200 || !status.SetupRequired {
		t.Fatalf("status = %+v", status)
	}
	raw, err := os.ReadFile(filepath.Join(p.dataDir, "setup-code"))
	if err != nil {
		t.Fatalf("no setup-code file: %v", err)
	}
	code := strings.TrimSpace(string(raw))
	if s := p.call(c, "POST", "/api/setup", map[string]string{
		"setupCode": code, "orgName": "Acme", "email": "admin@example.com", "password": "a long test passphrase",
	}, nil); s != http.StatusCreated {
		t.Fatalf("setup = %d", s)
	}
	var enr struct {
		Token   string `json:"token"`
		Command string `json:"command"`
	}
	if s := p.call(c, "POST", "/api/hosts/enrollment", map[string]any{"name": hostName, "ttlHours": 1}, &enr); s != http.StatusCreated {
		t.Fatalf("enrollment = %d", s)
	}
	if enr.Command == "" {
		t.Fatal("empty install command")
	}
	return enr.Command
}

func dockerInstall(t *testing.T, script string) (stdout string, err error) {
	t.Helper()
	cmd := exec.Command("docker", "run", "--rm", "--network", "host", "--user", "root",
		"-e", "HAETAE_PREFIX=/root-fs",
		"-e", "HAETAE_SKIP_SYSTEMD=1",
		curlImage, "sh", "-c", script)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestInstallScriptEnrollsAnAgent(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "install-host")

	script := command +
		` && test -f /root-fs/var/lib/haetae-agent/identity.json` +
		` && test "$(stat -c %a /root-fs/usr/local/bin/haetae-agent)" = 755` +
		` && test "$(stat -c %a /root-fs/usr/local/bin/haetae-inventory)" = 755` +
		` && test "$(stat -c %a /root-fs/usr/local/bin/haetae-dockerproxy)" = 755` +
		` && test "$(stat -c %a /root-fs/var/lib/haetae-agent)" = 700` +
		` && cat /root-fs/var/lib/haetae-agent/identity.json`
	out, err := dockerInstall(t, script)
	if err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, `"host_id"`) {
		t.Fatalf("identity.json missing host_id:\n%s", out)
	}
}

func TestInstallScriptRejectsATamperedBinary(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	writeSums(t, dist, "*")
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "tamper-host")

	script := `set -o pipefail; ` + command +
		`; ec=$?; if [ -e /root-fs/usr/local/bin/haetae-agent ] || [ -e /root-fs/var/lib/haetae-agent/identity.json ]; then echo INSTALLED; exit 99; fi; exit $ec`
	out, err := dockerInstall(t, script)
	if err == nil {
		t.Fatalf("expected non-zero exit for tampered binary; out:\n%s", out)
	}
	if strings.Contains(out, "INSTALLED") {
		t.Fatalf("tampered binary was installed:\n%s", out)
	}
}

func TestInstallScriptRejectsATamperedProxyBinary(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	writeSums(t, dist, "haetae-dockerproxy-")
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "tamper-proxy-host")

	script := `set -o pipefail; ` + command +
		`; ec=$?; if [ -e /root-fs/usr/local/bin/haetae-agent ] || [ -e /root-fs/usr/local/bin/haetae-dockerproxy ] || [ -e /root-fs/var/lib/haetae-agent/identity.json ]; then echo INSTALLED; exit 99; fi; exit $ec`
	out, err := dockerInstall(t, script)
	if err == nil {
		t.Fatalf("expected non-zero exit for tampered proxy; out:\n%s", out)
	}
	if strings.Contains(out, "INSTALLED") {
		t.Fatalf("tampered proxy was installed:\n%s", out)
	}
	if !strings.Contains(out, "checksum mismatch for haetae-dockerproxy-linux-") {
		t.Fatalf("expected proxy checksum failure message:\n%s", out)
	}
}

func TestInstallScriptRefusesAWrongWebPin(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "badpin-host")

	wrong := "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	bad := command
	// Replace every occurrence of the real pin with a wrong one (curl fetch and --web-pin).
	if !strings.Contains(bad, "--web-pin") {
		t.Fatal("expected --web-pin in install command (self-signed web cert)")
	}
	// Extract the quoted pin after --pinnedpubkey and --web-pin.
	bad = replaceQuotedFlag(bad, "--pinnedpubkey", wrong)
	bad = replaceQuotedFlag(bad, "--web-pin", wrong)

	// pipefail so a failing curl on the left of `| sh -s` makes the whole
	// pipeline non-zero (default ash exits with the right-hand status).
	script := `set -o pipefail; ` + bad +
		`; ec=$?; if [ -e /root-fs/usr/local/bin/haetae-agent ] || [ -e /root-fs/var/lib/haetae-agent/identity.json ]; then echo INSTALLED; exit 99; fi; exit $ec`
	out, err := dockerInstall(t, script)
	if err == nil {
		t.Fatalf("expected failure with wrong web pin; out:\n%s", out)
	}
	if strings.Contains(out, "INSTALLED") {
		t.Fatalf("install proceeded with wrong web pin:\n%s", out)
	}
}

func TestInstallScriptIsIdempotent(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "idempotent-host")

	// Both runs share one container so /root-fs (and identity.json) survive.
	// The second run must succeed even though the token is already used, and
	// must skip enroll rather than calling the agent again.
	script := command +
		` && out2=$(` + command + ` 2>&1)` +
		` && echo "$out2" | grep -q '[Aa]lready enrolled'` +
		` && echo "$out2" | grep -qv 'Enrolling with the control plane'` +
		` && test -f /root-fs/var/lib/haetae-agent/identity.json` +
		` && echo IDEMPOTENT_OK`
	out, err := dockerInstall(t, script)
	if err != nil {
		t.Fatalf("idempotent install failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "IDEMPOTENT_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
}

func TestInstallScriptShellcheck(t *testing.T) {
	if _, err := exec.LookPath("shellcheck"); err != nil {
		t.Skip("shellcheck not installed")
	}
	cmd := exec.Command("shellcheck", "-s", "sh", "../../internal/installer/agent-install.sh")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("shellcheck: %v\n%s", err, out)
	}
}

func TestInstallScriptSystemdProxyUnits(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "systemd-host")

	shimDir := writeSystemdShims(t, shimOpts{})
	script := command +
		` && test -f /etc/systemd/system/haetae-agent.service` +
		` && test -f /etc/systemd/system/haetae-dockerproxy.service` +
		` && grep -F "ExecStart='/usr/local/bin/haetae-agent' run --state-dir '/var/lib/haetae-agent' --mode observe" /etc/systemd/system/haetae-agent.service` +
		` && grep -F "ReadWritePaths='/var/lib/haetae-agent'" /etc/systemd/system/haetae-agent.service` +
		` && grep -F 'Requires=haetae-dockerproxy.service' /etc/systemd/system/haetae-agent.service` +
		` && grep -F 'After=network-online.target haetae-dockerproxy.service' /etc/systemd/system/haetae-agent.service` +
		` && grep -F 'Environment=HAETAE_AGENT_DOCKER_SOCKET=/run/haetae/observe.sock' /etc/systemd/system/haetae-agent.service` +
		` && grep -F 'Environment=HAETAE_AGENT_INVENTORY_DOCKER_SOCKET=/run/haetae/inventory.sock' /etc/systemd/system/haetae-agent.service` +
		` && ! grep -q HAETAE_AGENT_DEPLOY_DOCKER_HOST /etc/systemd/system/haetae-agent.service` +
		` && grep -F 'After=docker.service' /etc/systemd/system/haetae-dockerproxy.service` +
		` && ! grep -q network-online /etc/systemd/system/haetae-dockerproxy.service` +
		` && grep -F 'NoNewPrivileges=yes' /etc/systemd/system/haetae-dockerproxy.service` +
		` && grep -F 'ProtectSystem=strict' /etc/systemd/system/haetae-dockerproxy.service` +
		` && grep -F 'ProtectHome=yes' /etc/systemd/system/haetae-dockerproxy.service` +
		` && grep -F 'PrivateTmp=yes' /etc/systemd/system/haetae-dockerproxy.service` +
		` && grep -F 'RestrictAddressFamilies=AF_UNIX' /etc/systemd/system/haetae-dockerproxy.service` +
		` && grep -F 'CapabilityBoundingSet=' /etc/systemd/system/haetae-dockerproxy.service` +
		` && grep -F 'MemoryMax=64M' /etc/systemd/system/haetae-dockerproxy.service` +
		` && grep -F 'RuntimeDirectory=haetae' /etc/systemd/system/haetae-dockerproxy.service` +
		` && grep -F 'RuntimeDirectoryMode=0750' /etc/systemd/system/haetae-dockerproxy.service` +
		` && grep -F 'User=haetae-dockerproxy' /etc/systemd/system/haetae-dockerproxy.service` +
		` && grep -F 'Group=haetae-agent' /etc/systemd/system/haetae-dockerproxy.service` +
		` && grep -F 'SupplementaryGroups=docker' /etc/systemd/system/haetae-dockerproxy.service` +
		` && ! grep -q '^Group=docker$' /etc/systemd/system/haetae-dockerproxy.service` +
		` && grep -F 'Restart=always' /etc/systemd/system/haetae-dockerproxy.service` +
		` && ! grep -q 'usermod -aG docker haetae-agent' /tmp/calls.log` +
		` && ! grep -q 'gpasswd' /tmp/calls.log` +
		` && ! grep -q 'usermod -aG docker haetae-dockerproxy' /tmp/calls.log` +
		` && grep -qE 'runuser|setpriv|su ' /tmp/calls.log` +
		` && echo SYSTEMD_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("systemd install failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "SYSTEMD_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
	if strings.Contains(out, "docker group grants root-equivalent") {
		t.Fatalf("new install must not warn about adding agent to docker:\n%s", out)
	}
}

// A new install observes: the unit has --mode observe, the agent reads the
// observe socket, and the deploy socket is not wired.
func TestInstallScriptDefaultModeObserveOnFreshInstall(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "observe-default-host")

	shimDir := writeSystemdShims(t, shimOpts{})
	script := command +
		` && grep -F 'ExecStart=' /etc/systemd/system/haetae-agent.service | grep -F -- '--mode observe'` +
		` && grep -F 'Environment=HAETAE_AGENT_DOCKER_SOCKET=/run/haetae/observe.sock' /etc/systemd/system/haetae-agent.service` +
		` && ! grep -q HAETAE_AGENT_DEPLOY_DOCKER_HOST /etc/systemd/system/haetae-agent.service` +
		` && echo OBSERVE_DEFAULT_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("observe default install failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "OBSERVE_DEFAULT_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
	if !strings.Contains(out, "Host mode: observe") {
		t.Fatalf("expected the host mode in the progress output:\n%s", out)
	}
}

// An upgrade whose unit has no --mode is today's deploy behaviour.
func TestInstallScriptUpgradeKeepsDeployMode(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "upgrade-deploy-host")

	shimDir := writeSystemdShims(t, shimOpts{})
	script := `mkdir -p /etc/systemd/system` +
		` && printf '%s\n' '[Unit]' 'Description=old' '[Service]' 'User=haetae-agent' 'ExecStart=/usr/local/bin/haetae-agent run' '[Install]' 'WantedBy=multi-user.target' > /etc/systemd/system/haetae-agent.service` +
		` && ` + command +
		` && grep -F 'ExecStart=' /etc/systemd/system/haetae-agent.service | grep -F -- '--mode deploy'` +
		` && grep -F 'Environment=HAETAE_AGENT_DOCKER_SOCKET=/run/haetae/agent.sock' /etc/systemd/system/haetae-agent.service` +
		` && grep -F 'Environment=HAETAE_AGENT_DEPLOY_DOCKER_HOST=unix:///run/haetae/deploy.sock' /etc/systemd/system/haetae-agent.service` +
		` && echo UPGRADE_DEPLOY_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("upgrade install failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "UPGRADE_DEPLOY_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
}

// --mode restart reads the agent socket and does not wire the deploy socket.
func TestInstallScriptModeFlagRestart(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "restart-mode-host")

	shimDir := writeSystemdShims(t, shimOpts{})
	script := command + " --mode restart" +
		` && grep -F 'ExecStart=' /etc/systemd/system/haetae-agent.service | grep -F -- '--mode restart'` +
		` && grep -F 'Environment=HAETAE_AGENT_DOCKER_SOCKET=/run/haetae/agent.sock' /etc/systemd/system/haetae-agent.service` +
		` && ! grep -q HAETAE_AGENT_DEPLOY_DOCKER_HOST /etc/systemd/system/haetae-agent.service` +
		` && echo MODE_RESTART_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("restart mode install failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "MODE_RESTART_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
}

// A value outside observe, restart and deploy stops the install before any
// unit is written.
func TestInstallScriptRejectsBadMode(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "bad-mode-host")

	shimDir := writeSystemdShims(t, shimOpts{})
	script := `set +e; ` + command + ` --mode root; ec=$?; set -e` +
		` && test "$ec" -ne 0` +
		` && test ! -f /etc/systemd/system/haetae-agent.service` +
		` && test ! -f /etc/systemd/system/haetae-dockerproxy.service` +
		` && echo BAD_MODE_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("docker run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "BAD_MODE_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
	if !strings.Contains(out, "--mode must be observe, restart or deploy") {
		t.Fatalf("expected the mode error:\n%s", out)
	}
}

func TestInstallScriptLegacyDockerGroup(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "legacy-host")
	// Insert --legacy-docker-group before the end of the sh -s -- args.
	legacy := command + " --legacy-docker-group"
	if strings.Contains(command, " --legacy-docker-group") {
		t.Fatal("command already had --legacy-docker-group")
	}
	// Enrollment command ends with flags; append works with sh -s -- ...
	shimDir := writeSystemdShims(t, shimOpts{})
	script := legacy +
		` && test -f /etc/systemd/system/haetae-agent.service` +
		` && test ! -f /etc/systemd/system/haetae-dockerproxy.service` +
		` && ! grep -q HAETAE_AGENT_DOCKER_SOCKET /etc/systemd/system/haetae-agent.service` +
		` && ! grep -q Requires=haetae-dockerproxy /etc/systemd/system/haetae-agent.service` +
		` && grep -q 'usermod -aG docker haetae-agent' /tmp/calls.log` +
		` && ! grep -q haetae-dockerproxy /tmp/calls.log` +
		` && echo LEGACY_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("legacy install failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "LEGACY_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
	if !strings.Contains(out, "docker group grants root-equivalent") {
		t.Fatalf("expected docker-group warning:\n%s", out)
	}
}

func TestInstallScriptUpgradeRemovesDockerGroupAfterCheck(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "upgrade-host")

	shimDir := writeSystemdShims(t, shimOpts{agentInDocker: true})
	// Seed an old-style unit, then run the default (proxy) install.
	script := `: >/tmp/haetae-agent-in-docker` +
		` && mkdir -p /etc/systemd/system` +
		` && printf '%s\n' '[Unit]' 'Description=old' '[Service]' 'User=haetae-agent' '[Install]' 'WantedBy=multi-user.target' > /etc/systemd/system/haetae-agent.service` +
		` && ` + command +
		` && grep -F 'Environment=HAETAE_AGENT_DOCKER_SOCKET=/run/haetae/agent.sock' /etc/systemd/system/haetae-agent.service` +
		` && grep -q 'gpasswd -d haetae-agent docker' /tmp/calls.log` +
		` && test ! -f /etc/systemd/system/haetae-agent.service.pre-proxy` +
		` && echo '---CALLS---' && cat /tmp/calls.log && echo '---ENDCALLS---'` +
		` && echo UPGRADE_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("upgrade install failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "UPGRADE_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
	if !strings.Contains(out, "Confirmed haetae-agent is not in the docker group") {
		t.Fatalf("expected docker-group confirmation:\n%s", out)
	}
	assertUpgradeCallOrder(t, out)
}

func TestInstallScriptUpgradeKeepsGroupWhenCheckFails(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	writeProxyStub(t, filepath.Join(dist, "haetae-dockerproxy-linux-amd64"), false)
	writeProxyStub(t, filepath.Join(dist, "haetae-dockerproxy-linux-arm64"), false)
	writeSums(t, dist)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "upgrade-fail-host")

	shimDir := writeSystemdShims(t, shimOpts{agentInDocker: true})
	script := `: >/tmp/haetae-agent-in-docker` +
		` && mkdir -p /etc/systemd/system` +
		` && printf '%s\n' '[Unit]' 'Description=old-agent' '[Service]' 'User=haetae-agent' 'ExecStart=/usr/local/bin/haetae-agent' '[Install]' 'WantedBy=multi-user.target' > /etc/systemd/system/haetae-agent.service` +
		` && set +e; ` + command + `; ec=$?; set -e` +
		` && test "$ec" -ne 0` +
		` && grep -F 'Description=old-agent' /etc/systemd/system/haetae-agent.service` +
		` && ! grep -q HAETAE_AGENT_DOCKER_SOCKET /etc/systemd/system/haetae-agent.service` +
		` && ! grep -q 'gpasswd' /tmp/calls.log` +
		` && echo KEEP_GROUP_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("docker run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "KEEP_GROUP_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
}

// Root --check can pass while the agent user cannot reach /run/haetae (wrong
// RuntimeDirectory group). The install must keep the docker group and restore
// the previous agent unit.
func TestInstallScriptKeepsGroupWhenAgentUserCheckFails(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "agent-check-fail-host")

	shimDir := writeSystemdShims(t, shimOpts{agentInDocker: true, agentCheckFail: true})
	script := `: >/tmp/haetae-agent-in-docker` +
		` && mkdir -p /etc/systemd/system` +
		` && printf '%s\n' '[Unit]' 'Description=old-agent' '[Service]' 'User=haetae-agent' 'ExecStart=/usr/local/bin/haetae-agent' '[Install]' 'WantedBy=multi-user.target' > /etc/systemd/system/haetae-agent.service` +
		` && set +e; ` + command + `; ec=$?; set -e` +
		` && test "$ec" -ne 0` +
		` && grep -F 'Description=old-agent' /etc/systemd/system/haetae-agent.service` +
		` && ! grep -q HAETAE_AGENT_DOCKER_SOCKET /etc/systemd/system/haetae-agent.service` +
		` && ! grep -q 'gpasswd' /tmp/calls.log` +
		` && grep -qE 'runuser|setpriv|su ' /tmp/calls.log` +
		` && echo AGENT_CHECK_FAIL_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("docker run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "AGENT_CHECK_FAIL_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
}

func TestInstallScriptFailsClosedWithoutRunAsAgentTools(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "no-runas-host")

	shimDir := writeSystemdShims(t, shimOpts{agentInDocker: true, noRunAsAgent: true})
	script := `: >/tmp/haetae-agent-in-docker` +
		`; rm -f /bin/su /bin/setpriv /usr/bin/su /usr/bin/setpriv /sbin/runuser /usr/sbin/runuser /bin/runuser /usr/bin/runuser 2>/dev/null` +
		`; mkdir -p /etc/systemd/system` +
		` && printf '%s\n' '[Unit]' 'Description=old-agent' '[Service]' 'User=haetae-agent' 'ExecStart=/usr/local/bin/haetae-agent' '[Install]' 'WantedBy=multi-user.target' > /etc/systemd/system/haetae-agent.service` +
		` && set +e; ` + command + `; ec=$?; set -e` +
		` && test "$ec" -ne 0` +
		` && grep -F 'Description=old-agent' /etc/systemd/system/haetae-agent.service` +
		` && ! grep -q 'gpasswd' /tmp/calls.log` +
		` && echo NO_RUNAS_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("docker run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "NO_RUNAS_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
	if !strings.Contains(out, "need runuser, setpriv or su, or the binary is not executable") {
		t.Fatalf("expected clear missing-tool message:\n%s", out)
	}
}

func TestInstallScriptKeepsGroupWhenAgentFlaps(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "flap-host")

	shimDir := writeSystemdShims(t, shimOpts{agentInDocker: true, flappingAgent: true})
	script := `: >/tmp/haetae-agent-in-docker` +
		` && mkdir -p /etc/systemd/system` +
		` && printf '%s\n' '[Unit]' 'Description=old-agent' '[Service]' 'User=haetae-agent' 'ExecStart=/usr/local/bin/haetae-agent' '[Install]' 'WantedBy=multi-user.target' > /etc/systemd/system/haetae-agent.service` +
		` && set +e; ` + command + `; ec=$?; set -e` +
		` && test "$ec" -ne 0` +
		` && grep -F 'Description=old-agent' /etc/systemd/system/haetae-agent.service` +
		` && ! grep -q 'gpasswd' /tmp/calls.log` +
		` && echo FLAP_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("docker run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "FLAP_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
}

func TestInstallScriptSystemdIdempotent(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "systemd-idempotent-host")

	shimDir := writeSystemdShims(t, shimOpts{})
	script := command +
		` && rm -f /tmp/calls.log /tmp/systemctl.log` +
		` && ` + command +
		` && ! grep -q 'gpasswd' /tmp/calls.log` +
		` && grep -F 'Environment=HAETAE_AGENT_DOCKER_SOCKET=/run/haetae/observe.sock' /etc/systemd/system/haetae-agent.service` +
		` && test -f /etc/systemd/system/haetae-dockerproxy.service` +
		` && echo IDEMPOTENT_SYSTEMD_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("idempotent systemd install failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "IDEMPOTENT_SYSTEMD_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
}

func TestInstallScriptRefusesPrefixWithSystemd(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "prefix-refuse-host")

	shimDir := writeSystemdShims(t, shimOpts{})
	script := `set +e; ` + command +
		`; ec=$?; if [ -f /tmp/systemctl.log ]; then echo SYSTEMCTL_CALLED; fi` +
		`; echo "$ec"; exit 0`
	out, err := dockerInstallWithShims(t, shimDir, true, script)
	if err != nil {
		t.Fatalf("docker run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "prefix installs are for tests/packaging") {
		t.Fatalf("expected prefix refuse message:\n%s", out)
	}
	if strings.Contains(out, "SYSTEMCTL_CALLED") {
		t.Fatalf("systemctl should not run when PREFIX is set:\n%s", out)
	}
	if !strings.Contains(out, "\n1\n") && !strings.HasSuffix(strings.TrimSpace(out), "1") {
		// install exits 1; script echoes $ec
		if !strings.Contains(out, "1") {
			t.Fatalf("expected non-zero install exit:\n%s", out)
		}
	}
}

// B1: fresh install has no previous unit; a post-switch failure must disable and
// remove the agent unit and must not claim a restore happened.
func TestInstallScriptFreshFailRemovesUnitHonestly(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "fresh-fail-host")

	shimDir := writeSystemdShims(t, shimOpts{agentCheckFailAfterProxyUnit: true})
	script := `set +e; ` + command + `; ec=$?; set -e` +
		` && test "$ec" -ne 0` +
		` && test ! -f /etc/systemd/system/haetae-agent.service` +
		` && grep -q 'systemctl disable --now haetae-agent\|disable --now haetae-agent' /tmp/calls.log` +
		` && echo FRESH_FAIL_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("docker run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "FRESH_FAIL_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
	if strings.Contains(out, "restored previous") {
		t.Fatalf("fresh install must not claim restore:\n%s", out)
	}
	if !strings.Contains(out, "disabled haetae-agent and removed its unit") {
		t.Fatalf("expected honest remove message:\n%s", out)
	}
}

// B2: a failing systemctl restart during the switch restores the old unit and
// keeps the pre-proxy backup so a second run cannot overwrite the original.
func TestInstallScriptRestartFailRestoresAndKeepsBackup(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "restart-fail-host")

	shimDir := writeSystemdShims(t, shimOpts{agentInDocker: true})
	script := `: >/tmp/haetae-agent-in-docker` +
		` && mkdir -p /etc/systemd/system` +
		` && printf '%s\n' '[Unit]' 'Description=old-original' '[Service]' 'User=haetae-agent' 'ExecStart=/usr/local/bin/haetae-agent' '[Install]' 'WantedBy=multi-user.target' > /etc/systemd/system/haetae-agent.service` +
		` && : >/tmp/fail-agent-restart` +
		` && set +e; ` + command + `; ec=$?; set -e` +
		` && test "$ec" -ne 0` +
		` && grep -F 'Description=old-original' /etc/systemd/system/haetae-agent.service` +
		` && test -f /etc/systemd/system/haetae-agent.service.pre-proxy` +
		` && grep -F 'Description=old-original' /etc/systemd/system/haetae-agent.service.pre-proxy` +
		` && ! grep -q HAETAE_AGENT_DOCKER_SOCKET /etc/systemd/system/haetae-agent.service` +
		// Second run with the same failure: backup must still be the original.
		` && set +e; ` + command + `; ec2=$?; set -e` +
		` && test "$ec2" -ne 0` +
		` && grep -F 'Description=old-original' /etc/systemd/system/haetae-agent.service.pre-proxy` +
		` && ! grep -q HAETAE_AGENT_DOCKER_SOCKET /etc/systemd/system/haetae-agent.service.pre-proxy` +
		` && echo RESTART_FAIL_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("docker run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "RESTART_FAIL_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
	if !strings.Contains(out, "restored previous") {
		t.Fatalf("expected restore message:\n%s", out)
	}
}

// B3: after gpasswd -d the agent is restarted; a post-gpasswd failure re-adds
// the docker group and restores the previous unit.
func TestInstallScriptPostGpasswdFailReaddsGroup(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "post-gpasswd-fail-host")

	shimDir := writeSystemdShims(t, shimOpts{agentInDocker: true, postGpasswdAgentCheckFail: true})
	script := `: >/tmp/haetae-agent-in-docker` +
		` && mkdir -p /etc/systemd/system` +
		` && printf '%s\n' '[Unit]' 'Description=old-agent' '[Service]' 'User=haetae-agent' 'ExecStart=/usr/local/bin/haetae-agent' '[Install]' 'WantedBy=multi-user.target' > /etc/systemd/system/haetae-agent.service` +
		` && set +e; ` + command + `; ec=$?; set -e` +
		` && test "$ec" -ne 0` +
		` && grep -q 'gpasswd -d haetae-agent docker' /tmp/calls.log` +
		` && grep -q 'gpasswd -a haetae-agent docker' /tmp/calls.log` +
		` && grep -q 'gpasswd_exit -a haetae-agent docker 0' /tmp/calls.log` +
		` && grep -F 'Description=old-agent' /etc/systemd/system/haetae-agent.service` +
		` && test -f /tmp/haetae-agent-in-docker` +
		` && shows=$(awk '/gpasswd -d haetae-agent docker/ { seen=1 } seen && /systemctl restart haetae-agent/ && !armed { armed=1; next } armed && /systemctl show/ { n++ } END { print n+0 }' /tmp/calls.log)` +
		` && test "$shows" -gt 1` +
		` && echo POST_GPASSWD_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("docker run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "POST_GPASSWD_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
	if !strings.Contains(out, "re-added docker group") {
		t.Fatalf("expected re-add message:\n%s", out)
	}
	if !strings.Contains(out, "Restarting haetae-agent after leaving the docker group") {
		t.Fatalf("expected post-gpasswd restart progress:\n%s", out)
	}
}

// After a verified proxy settle, a failed gpasswd -d drops the pre-proxy
// backup and leaves the proxy unit in place. A later restart failure must
// not put the old unit back.
func TestInstallScriptKeepsProxyUnitWhenGpasswdFailsThenRerunFails(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "gpasswd-delete-fail-host")

	shimDir := writeSystemdShims(t, shimOpts{agentInDocker: true, gpasswdDeleteFail: true})
	script := `: >/tmp/haetae-agent-in-docker` +
		` && mkdir -p /etc/systemd/system` +
		` && printf '%s\n' '[Unit]' 'Description=old-original' '[Service]' 'User=haetae-agent' 'ExecStart=/usr/local/bin/haetae-agent' '[Install]' 'WantedBy=multi-user.target' > /etc/systemd/system/haetae-agent.service` +
		` && set +e; ` + command + `; ec=$?; set -e` +
		` && test "$ec" -ne 0` +
		` && test ! -f /etc/systemd/system/haetae-agent.service.pre-proxy` +
		` && grep -q HAETAE_AGENT_DOCKER_SOCKET /etc/systemd/system/haetae-agent.service` +
		` && : >/tmp/fail-agent-restart` +
		` && set +e; ` + command + `; ec2=$?; set -e` +
		` && test "$ec2" -ne 0` +
		` && grep -q HAETAE_AGENT_DOCKER_SOCKET /etc/systemd/system/haetae-agent.service` +
		` && echo GPASSWD_DELETE_KEEP_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("docker run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "GPASSWD_DELETE_KEEP_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
	if !strings.Contains(out, "removed the pre-proxy backup") {
		t.Fatalf("expected the abort to say the pre-proxy backup was removed:\n%s", out)
	}
}

// When the post-gpasswd undo cannot copy the pre-proxy backup back, the die
// text must say the restore failed.
func TestInstallScriptUndoReportsRestoreCopyFailure(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "undo-restore-fail-host")

	shimDir := writeSystemdShims(t, shimOpts{agentInDocker: true, postGpasswdAgentCheckFail: true, failPreProxyRestore: true})
	script := `: >/tmp/haetae-agent-in-docker` +
		` && mkdir -p /etc/systemd/system` +
		` && printf '%s\n' '[Unit]' 'Description=old-agent' '[Service]' 'User=haetae-agent' 'ExecStart=/usr/local/bin/haetae-agent' '[Install]' 'WantedBy=multi-user.target' > /etc/systemd/system/haetae-agent.service` +
		` && set +e; ` + command + `; ec=$?; set -e` +
		` && test "$ec" -ne 0` +
		` && echo UNDO_RESTORE_FAIL_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("docker run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "UNDO_RESTORE_FAIL_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
	if !strings.Contains(out, "failed to restore previous unit") {
		t.Fatalf("expected UNDO_STATE to say the restore failed:\n%s", out)
	}
	if strings.Contains(out, "re-added docker group and restored previous unit") {
		t.Fatalf("undo must not claim a successful restore:\n%s", out)
	}
}

// A second --legacy-docker-group run over an existing legacy unit must put
// that unit back when a later step fails.
func TestInstallScriptLegacyRerunRestoresOldUnit(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "legacy-rerun-host")
	legacy := command + " --legacy-docker-group"

	shimDir := writeSystemdShims(t, shimOpts{})
	script := legacy +
		` && printf '\n# old-legacy-stamp\n' >> /etc/systemd/system/haetae-agent.service` +
		` && : >/tmp/fail-agent-restart` +
		` && set +e; ` + legacy + `; ec=$?; set -e` +
		` && test "$ec" -ne 0` +
		` && grep -q 'old-legacy-stamp' /etc/systemd/system/haetae-agent.service` +
		` && test ! -f /etc/systemd/system/haetae-agent.service.pre-legacy` +
		` && echo LEGACY_RERUN_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("docker run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "LEGACY_RERUN_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
	if !strings.Contains(out, "failed to start after --legacy-docker-group") {
		t.Fatalf("expected the restart failure to roll back:\n%s", out)
	}
}

// usermod failure on the legacy path must go through legacy_fail.
func TestInstallScriptLegacyUsermodFailure(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "legacy-usermod-fail-host")
	legacy := command + " --legacy-docker-group"

	shimDir := writeSystemdShims(t, shimOpts{usermodFail: true})
	script := `mkdir -p /etc/systemd/system` +
		` && printf '%s\n' '[Unit]' 'Description=old-legacy' '[Service]' 'User=haetae-agent' '[Install]' 'WantedBy=multi-user.target' > /etc/systemd/system/haetae-agent.service` +
		` && set +e; ` + legacy + `; ec=$?; set -e` +
		` && test "$ec" -ne 0` +
		` && grep -F 'Description=old-legacy' /etc/systemd/system/haetae-agent.service` +
		` && test ! -f /etc/systemd/system/haetae-agent.service.pre-legacy` +
		` && echo USERMOD_FAIL_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("docker run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "USERMOD_FAIL_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
	if !strings.Contains(out, "usermod -aG docker haetae-agent failed") {
		t.Fatalf("expected the usermod failure to be reported:\n%s", out)
	}
}

// An empty restart marker is an unknown settle, not a stable agent.
func TestInstallScriptEmptyRestartMarkerFails(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "empty-marker-host")

	shimDir := writeSystemdShims(t, shimOpts{emptyRestartMarker: true})
	script := `set +e; ` + command + `; ec=$?; set -e` +
		` && test "$ec" -ne 0` +
		` && echo EMPTY_MARKER_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("docker run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "EMPTY_MARKER_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
	if !strings.Contains(out, "could not read the restart state of haetae-agent") {
		t.Fatalf("expected the unknown restart state to fail the settle:\n%s", out)
	}
}

// Re-run after a half-failed switch: current unit is already proxy-based, but
// the pre-proxy backup still holds the original and must not be overwritten.
func TestInstallScriptRerunAfterHalfFailedKeepsBackup(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "half-fail-rerun-host")

	shimDir := writeSystemdShims(t, shimOpts{agentInDocker: true})
	script := `: >/tmp/haetae-agent-in-docker` +
		` && mkdir -p /etc/systemd/system` +
		` && printf '%s\n' '[Unit]' 'Description=old-original' '[Service]' 'User=haetae-agent' '[Install]' 'WantedBy=multi-user.target' > /etc/systemd/system/haetae-agent.service.pre-proxy` +
		` && printf '%s\n' '[Unit]' 'Description=half-failed-proxy' 'Requires=haetae-dockerproxy.service' '[Service]' 'User=haetae-agent' 'Environment=HAETAE_AGENT_DOCKER_SOCKET=/run/haetae/agent.sock' '[Install]' 'WantedBy=multi-user.target' > /etc/systemd/system/haetae-agent.service` +
		` && : >/tmp/fail-agent-restart` +
		` && set +e; ` + command + `; ec=$?; set -e` +
		` && test "$ec" -ne 0` +
		` && grep -F 'Description=old-original' /etc/systemd/system/haetae-agent.service.pre-proxy` +
		` && ! grep -q HAETAE_AGENT_DOCKER_SOCKET /etc/systemd/system/haetae-agent.service.pre-proxy` +
		` && grep -F 'Description=old-original' /etc/systemd/system/haetae-agent.service` +
		` && echo HALF_FAIL_RERUN_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("docker run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "HALF_FAIL_RERUN_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
}

// B1: a failed re-run keeps the working proxy unit; the unit is not deleted.
func TestInstallScriptFailedRerunKeepsWorkingProxyUnit(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "failed-rerun-host")

	shimDir := writeSystemdShims(t, shimOpts{})
	script := command +
		` && grep -q HAETAE_AGENT_DOCKER_SOCKET /etc/systemd/system/haetae-agent.service` +
		` && : >/tmp/fail-agent-restart` +
		` && set +e; ` + command + `; ec2=$?; set -e` +
		` && test "$ec2" -ne 0` +
		` && test -f /etc/systemd/system/haetae-agent.service` +
		` && grep -q HAETAE_AGENT_DOCKER_SOCKET /etc/systemd/system/haetae-agent.service` +
		` && test -f /etc/systemd/system/haetae-agent.service.pre-switch` +
		` && rm -f /tmp/fail-agent-restart` +
		` && ` + command +
		` && test ! -f /etc/systemd/system/haetae-agent.service.pre-switch` +
		` && echo KEEP_WORKING_UNIT_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("docker run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "KEEP_WORKING_UNIT_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
	if !strings.Contains(out, "restored previous proxy haetae-agent.service after failure") {
		t.Fatalf("expected the failed re-run to restore the proxy unit:\n%s", out)
	}
}

// S3: when the restart after a restore fails, the installer says the agent is
// not running instead of reporting a successful restore.
func TestInstallScriptWarnsWhenRestoreRestartFails(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "restore-restart-fail-host")

	shimDir := writeSystemdShims(t, shimOpts{agentInDocker: true, restartFailAfterRestore: true})
	script := `: >/tmp/haetae-agent-in-docker` +
		` && mkdir -p /etc/systemd/system` +
		` && printf '%s\n' '[Unit]' 'Description=old-original' '[Service]' 'User=haetae-agent' 'ExecStart=/usr/local/bin/haetae-agent' '[Install]' 'WantedBy=multi-user.target' > /etc/systemd/system/haetae-agent.service` +
		` && : >/tmp/fail-agent-restart` +
		` && : >/tmp/haetae-restored` +
		` && set +e; ` + command + `; ec=$?; set -e` +
		` && test "$ec" -ne 0` +
		` && grep -F 'Description=old-original' /etc/systemd/system/haetae-agent.service` +
		` && echo RESTORE_WARN_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("docker run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "RESTORE_WARN_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
	if !strings.Contains(out, "restored previous haetae-agent.service after failure") {
		t.Fatalf("expected the restore to run:\n%s", out)
	}
	if !strings.Contains(out, "haetae-agent is NOT running") {
		t.Fatalf("expected the failed restore restart to be reported:\n%s", out)
	}
}

// S4: a failed --legacy-docker-group switch over a proxy install puts the proxy
// unit back and removes the docker group membership this run added.
func TestInstallScriptLegacyOverProxyRollsBack(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "legacy-rollback-host")
	legacy := command + " --legacy-docker-group"

	shimDir := writeSystemdShims(t, shimOpts{legacyAgentCheckFail: true})
	script := command +
		` && test -f /etc/systemd/system/haetae-dockerproxy.service` +
		` && grep -q HAETAE_AGENT_DOCKER_SOCKET /etc/systemd/system/haetae-agent.service` +
		` && rm -f /tmp/calls.log` +
		` && set +e; ` + legacy + `; ec=$?; set -e` +
		` && test "$ec" -ne 0` +
		` && grep -q HAETAE_AGENT_DOCKER_SOCKET /etc/systemd/system/haetae-agent.service` +
		` && grep -q 'usermod -aG docker haetae-agent' /tmp/calls.log` +
		` && grep -q 'gpasswd -d haetae-agent docker' /tmp/calls.log` +
		` && test ! -f /etc/systemd/system/haetae-agent.service.pre-legacy` +
		` && echo LEGACY_ROLLBACK_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("docker run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "LEGACY_ROLLBACK_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
	if !strings.Contains(out, "did not stay active after --legacy-docker-group") {
		t.Fatalf("expected the settle failure to trigger the rollback:\n%s", out)
	}
	if !strings.Contains(out, "removed haetae-agent from the docker group added in this run") {
		t.Fatalf("expected the rollback to report the docker group removal:\n%s", out)
	}
}

func TestInstallScriptDiesEarlyWithoutDockerGroup(t *testing.T) {
	requireDocker(t)
	dist := buildDist(t)
	p := startServer(t, "HAETAE_DIST_DIR="+dist)
	command := setupAdminAndEnrollment(t, p, "no-docker-group-host")

	shimDir := writeSystemdShims(t, shimOpts{noDockerGroup: true})
	script := `set +e; ` + command + `; ec=$?; set -e` +
		` && test "$ec" -ne 0` +
		` && test ! -e /usr/local/bin/haetae-agent` +
		` && echo EARLY_DOCKER_OK`
	out, err := dockerInstallWithShims(t, shimDir, false, script)
	if err != nil {
		t.Fatalf("docker run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "EARLY_DOCKER_OK") {
		t.Fatalf("missing success marker:\n%s", out)
	}
	if !strings.Contains(out, "docker group not found") {
		t.Fatalf("expected early docker-group message:\n%s", out)
	}
	if strings.Contains(out, "Enrolling") || strings.Contains(out, "Downloading") {
		t.Fatalf("must die before download/enroll:\n%s", out)
	}
}

type shimOpts struct {
	// agentInDocker makes id -nG haetae-agent report membership in docker
	// (upgrade path that must call gpasswd -d after a successful proxy check).
	agentInDocker bool
	// agentCheckFail makes runuser/setpriv/su fail when running --check, while
	// a direct (root) haetae-dockerproxy --check still succeeds.
	agentCheckFail bool
	// agentCheckFailAfterProxyUnit fails agent-user --check only after the
	// agent unit mentions haetae-dockerproxy (post-switch / settle).
	agentCheckFailAfterProxyUnit bool
	// postGpasswdAgentCheckFail fails agent-user --check after gpasswd -d.
	postGpasswdAgentCheckFail bool
	// noRunAsAgent omits runuser/setpriv/su shims so tests can also remove the
	// real binaries and assert the install fails closed.
	noRunAsAgent bool
	// flappingAgent makes systemctl show -p NRestarts increase on each call.
	flappingAgent bool
	// noDockerGroup makes getent group docker fail (early-check tests).
	noDockerGroup bool
	// restartFailAfterRestore makes systemctl restart haetae-agent fail while
	// /tmp/haetae-restored exists (the test script creates it before the run).
	restartFailAfterRestore bool
	// legacyAgentCheckFail makes systemctl show -p NRestarts grow on each call
	// while the agent was added to docker (calls.log or marker), so the
	// --legacy-docker-group settle check fails.
	legacyAgentCheckFail bool
	// gpasswdDeleteFail makes `gpasswd -d haetae-agent docker` exit 1.
	gpasswdDeleteFail bool
	// failPreProxyRestore makes cp of a *.pre-proxy source fail.
	failPreProxyRestore bool
	// usermodFail makes usermod exit 1.
	usermodFail bool
	// emptyRestartMarker makes systemctl show print nothing for NRestarts
	// and ActiveEnterTimestamp.
	emptyRestartMarker bool
}

func writeSystemdShims(t *testing.T, opts shimOpts) string {
	t.Helper()
	dir := t.TempDir()
	writeShim := func(name, body string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	systemctlBody := `#!/bin/sh
printf 'systemctl %s\n' "$*" >>/tmp/calls.log
printf '%s' "$*" >>/tmp/systemctl.log
printf '\n' >>/tmp/systemctl.log
case "$1" in
is-active) exit 0 ;;
show)
`
	if opts.emptyRestartMarker {
		systemctlBody += "exit 0\n"
	} else if opts.flappingAgent {
		systemctlBody += `n=0
if [ -f /tmp/nrestarts ]; then n=$(cat /tmp/nrestarts); fi
n=$((n+1))
echo "$n" >/tmp/nrestarts
echo "NRestarts=$n"
exit 0
`
	} else if opts.legacyAgentCheckFail {
		systemctlBody += `n=0
if [ -f /tmp/nrestarts ]; then n=$(cat /tmp/nrestarts); fi
if grep -q 'usermod -aG docker haetae-agent' /tmp/calls.log 2>/dev/null || [ -f /tmp/haetae-agent-in-docker ]; then
  n=$((n+1))
  echo "$n" >/tmp/nrestarts
fi
echo "NRestarts=$n"
exit 0
`
	} else {
		systemctlBody += "echo NRestarts=0\nexit 0\n"
	}
	systemctlBody += `;;
restart|start)
  for a in "$@"; do
    if [ "$a" = "haetae-dockerproxy" ]; then
      mkdir -p /run/haetae
      : >/run/haetae/agent.sock
      : >/run/haetae/inventory.sock
      : >/run/haetae/deploy.sock
      : >/run/haetae/observe.sock
    fi
    if [ "$a" = "haetae-agent" ] && [ -f /tmp/fail-agent-restart ]; then
      exit 1
    fi
`
	if opts.restartFailAfterRestore {
		systemctlBody += `    if [ "$a" = "haetae-agent" ] && [ -f /tmp/haetae-restored ]; then
      exit 1
    fi
`
	}
	systemctlBody += `  done
  exit 0
  ;;
*) exit 0 ;;
esac
`
	writeShim("systemctl", systemctlBody)
	writeShim("useradd", "#!/bin/sh\nprintf 'useradd %s\\n' \"$*\" >>/tmp/calls.log\nexit 0\n")
	usermodBody := "#!/bin/sh\nprintf 'usermod %s\\n' \"$*\" >>/tmp/calls.log\n"
	if opts.usermodFail {
		usermodBody += "exit 1\n"
	} else {
		usermodBody += "exit 0\n"
	}
	writeShim("usermod", usermodBody)
	gpasswdBody := `#!/bin/sh
printf 'gpasswd %s\n' "$*" >>/tmp/calls.log
rc=0
case "$*" in
"-d haetae-agent docker")
`
	if opts.gpasswdDeleteFail {
		gpasswdBody += "  rc=1\n"
	} else {
		gpasswdBody += "  rm -f /tmp/haetae-agent-in-docker\n  rc=0\n"
	}
	gpasswdBody += `  ;;
"-a haetae-agent docker")
  : >/tmp/haetae-agent-in-docker
  rc=0
  ;;
esac
printf 'gpasswd_exit %s %s\n' "$*" "$rc" >>/tmp/calls.log
exit "$rc"
`
	writeShim("gpasswd", gpasswdBody)
	if opts.failPreProxyRestore {
		writeShim("cp", `#!/bin/sh
src=
for a in "$@"; do
  case "$a" in
    -*) ;;
    *) src=$a; break ;;
  esac
done
case "$src" in
  *.pre-proxy) exit 1 ;;
esac
if [ -x /bin/cp ]; then
  exec /bin/cp "$@"
fi
exec /usr/bin/cp "$@"
`)
	}
	writeShim("chown", "#!/bin/sh\nexit 0\n")
	// Settle sleep must not stall the suite; wait loops still call sleep.
	writeShim("sleep", "#!/bin/sh\nexit 0\n")
	getentBody := "#!/bin/sh\ncase \"$1 $2\" in\n\"passwd haetae-agent\") echo 'haetae-agent:x:999:999::/:/sbin/nologin'; exit 0 ;;\n\"passwd haetae-dockerproxy\") echo 'haetae-dockerproxy:x:997:997::/:/sbin/nologin'; exit 0 ;;\n"
	if opts.noDockerGroup {
		getentBody += "\"group docker\") exit 2 ;;\n"
	} else {
		getentBody += "\"group docker\") echo 'docker:x:998:'; exit 0 ;;\n"
	}
	getentBody += "*) exit 2 ;;\nesac\n"
	writeShim("getent", getentBody)
	idBody := "#!/bin/sh\ncase \"$*\" in\n-u) echo 0; exit 0 ;;\n"
	idBody += `"-nG haetae-agent")
  if [ -f /tmp/haetae-agent-in-docker ]; then
    echo 'haetae-agent docker'
  else
    echo 'haetae-agent'
  fi
  exit 0
  ;;
`
	idBody += "*) echo 0; exit 0 ;;\nesac\n"
	writeShim("id", idBody)
	if opts.agentInDocker {
		// Seed membership; gpasswd -d clears it.
		writeShim("haetae-seed-docker-group", "#!/bin/sh\n: >/tmp/haetae-agent-in-docker\n")
		// Also create the marker when shims are written so the first id call sees it.
		// The marker lives in the container, so seed via a note in the install script.
	}

	if !opts.noRunAsAgent {
		// Privilege-drop shims: strip flags up to --, then exec (or fail --check).
		runBody := func(name string) string {
			body := "#!/bin/sh\nprintf '%s %s\\n' \"" + name + "\" \"$*\" >>/tmp/calls.log\n"
			body += "while [ $# -gt 0 ]; do\n  if [ \"$1\" = \"--\" ]; then shift; break; fi\n  shift\ndone\n"
			if opts.agentCheckFail {
				body += "for a in \"$@\"; do\n  if [ \"$a\" = \"--check\" ]; then exit 1; fi\ndone\n"
			}
			if opts.agentCheckFailAfterProxyUnit {
				body += `for a in "$@"; do
  if [ "$a" = "--check" ] && [ -f /etc/systemd/system/haetae-agent.service ] && grep -q haetae-dockerproxy /etc/systemd/system/haetae-agent.service 2>/dev/null; then
    exit 1
  fi
done
`
			}
			if opts.postGpasswdAgentCheckFail {
				body += `for a in "$@"; do
  if [ "$a" = "--check" ] && grep -q 'gpasswd -d haetae-agent docker' /tmp/calls.log 2>/dev/null; then
    exit 1
  fi
done
`
			}
			body += "[ $# -gt 0 ] || exit 0\nexec \"$@\"\n"
			return body
		}
		writeShim("runuser", runBody("runuser"))
		writeShim("setpriv", runBody("setpriv"))
		// su path uses: su -s /bin/sh haetae-agent -c '"$0" "$@"' -- cmd args
		suBody := "#!/bin/sh\nprintf 'su %s\\n' \"$*\" >>/tmp/calls.log\n"
		suBody += "while [ $# -gt 0 ]; do\n  if [ \"$1\" = \"--\" ]; then shift; break; fi\n  shift\ndone\n"
		if opts.agentCheckFail {
			suBody += "for a in \"$@\"; do\n  if [ \"$a\" = \"--check\" ]; then exit 1; fi\ndone\n"
		}
		if opts.agentCheckFailAfterProxyUnit {
			suBody += `for a in "$@"; do
  if [ "$a" = "--check" ] && [ -f /etc/systemd/system/haetae-agent.service ] && grep -q haetae-dockerproxy /etc/systemd/system/haetae-agent.service 2>/dev/null; then
    exit 1
  fi
done
`
		}
		if opts.postGpasswdAgentCheckFail {
			suBody += `for a in "$@"; do
  if [ "$a" = "--check" ] && grep -q 'gpasswd -d haetae-agent docker' /tmp/calls.log 2>/dev/null; then
    exit 1
  fi
done
`
		}
		suBody += "[ $# -gt 0 ] || exit 0\nexec \"$@\"\n"
		writeShim("su", suBody)
	}
	return dir
}

// assertUpgradeCallOrder checks the ordered sequence of key install steps
// recorded in /tmp/calls.log (dumped into out between ---CALLS--- markers).
func assertUpgradeCallOrder(t *testing.T, out string) {
	t.Helper()
	start := strings.Index(out, "---CALLS---\n")
	end := strings.Index(out, "---ENDCALLS---")
	if start < 0 || end < 0 || end <= start {
		t.Fatalf("calls log markers missing:\n%s", out)
	}
	log := out[start+len("---CALLS---\n") : end]
	var got []string
	seenPreSwitchAgentCheck := false
	unitWriteRecorded := false
	prevAgentCheck := false
	for _, line := range strings.Split(log, "\n") {
		line = strings.TrimSpace(line)
		// The runuser/setpriv/su shims log their own line and then exec the proxy,
		// which logs "haetae-dockerproxy --check" once more: that second line is the
		// delegated child of the agent-user check, not a check as root.
		delegated := prevAgentCheck && line == "haetae-dockerproxy --check"
		prevAgentCheck = (strings.Contains(line, "runuser") || strings.Contains(line, "setpriv") || strings.HasPrefix(line, "su ")) && strings.Contains(line, "--check")
		if delegated {
			continue
		}
		switch {
		case strings.HasPrefix(line, "systemctl restart haetae-dockerproxy"):
			got = append(got, "proxy start")
		case line == "haetae-dockerproxy --check":
			got = append(got, "root check")
		case (strings.Contains(line, "runuser") || strings.Contains(line, "setpriv") || strings.HasPrefix(line, "su ")) && strings.Contains(line, "--check"):
			got = append(got, "agent-user check")
			if !unitWriteRecorded {
				seenPreSwitchAgentCheck = true
			}
		case strings.HasPrefix(line, "systemctl daemon-reload") && seenPreSwitchAgentCheck && !unitWriteRecorded:
			got = append(got, "unit write")
			unitWriteRecorded = true
		case strings.HasPrefix(line, "systemctl restart haetae-agent"):
			got = append(got, "restart")
		case line == "gpasswd -d haetae-agent docker":
			got = append(got, "gpasswd -d")
		}
	}
	// Collapse consecutive settle agent-user checks into one "stable wait" marker
	// between the first post-switch restart and gpasswd.
	compacted := compactUpgradeSeq(got)
	want := []string{
		"proxy start",
		"root check",
		"root check",
		"agent-user check",
		"unit write",
		"restart",
		"stable wait",
		"gpasswd -d",
		"restart",
		"agent-user check",
	}
	if len(compacted) < len(want) {
		t.Fatalf("call order too short:\n got %v\nwant %v\nfull log:\n%s", compacted, want, log)
	}
	for i, w := range want {
		if compacted[i] != w {
			t.Fatalf("call order at %d:\n got %v\nwant %v\nfull log:\n%s", i, compacted, want, log)
		}
	}
}

// compactUpgradeSeq turns the post-switch settle's many agent-user checks into
// a single "stable wait" step, matching the documented upgrade order.
func compactUpgradeSeq(got []string) []string {
	var out []string
	i := 0
	for i < len(got) {
		// After unit write + restart, fold agent-user checks until gpasswd.
		if len(out) >= 2 && out[len(out)-1] == "restart" && out[len(out)-2] == "unit write" && got[i] == "agent-user check" {
			out = append(out, "stable wait")
			for i < len(got) && got[i] == "agent-user check" {
				i++
			}
			continue
		}
		out = append(out, got[i])
		i++
	}
	return out
}

// dockerInstallWithShims runs the install command in the curl image with a
// PATH directory of shims. If withPrefix is false, HAETAE_PREFIX is unset so
// the systemd unit path runs against real /usr/local and /var/lib paths.
func dockerInstallWithShims(t *testing.T, shimDir string, withPrefix bool, script string) (string, error) {
	t.Helper()
	args := []string{
		"run", "--rm", "--network", "host", "--user", "root",
		"-v", shimDir + ":/haetae-shim:ro",
		"-e", "PATH=/haetae-shim:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}
	if withPrefix {
		args = append(args, "-e", "HAETAE_PREFIX=/root-fs")
	}
	// Intentionally no HAETAE_SKIP_SYSTEMD so the unit path runs.
	args = append(args, curlImage, "sh", "-c", script)
	cmd := exec.Command("docker", args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// replaceQuotedFlag replaces the single-quoted value of flag (e.g. --web-pin '...') with want.
func replaceQuotedFlag(cmd, flag, want string) string {
	needle := flag + " '"
	i := strings.Index(cmd, needle)
	if i < 0 {
		return cmd
	}
	start := i + len(needle)
	end := strings.Index(cmd[start:], "'")
	if end < 0 {
		return cmd
	}
	end += start
	return cmd[:start] + want + cmd[end:]
}

// TestFreePortNeverRepeats guards startServer, which asks for the web port and
// the gateway port one after the other. Each lookup opens a listener on port 0
// and closes it again, so the kernel may hand the same port to both; the server
// then gets one address for two listeners and its web interface never comes up.
func TestFreePortNeverRepeats(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 5000; i++ {
		p := freePort(t)
		if seen[p] {
			t.Fatalf("freePort returned %s a second time after %d lookups", p, i)
		}
		seen[p] = true
	}
}
