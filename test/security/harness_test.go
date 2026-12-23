//go:build e2e_security

package security_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/alexseymer/haetae/internal/store/storetest"
	"github.com/alexseymer/haetae/internal/testports"
	"github.com/alexseymer/haetae/internal/testutil/dockerclean"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	adminEmail    = "admin@htest.example"
	adminPassword = "a long test passphrase"
)

// harness is one live server + enrolled agent + crafted vuln listing.
type harness struct {
	t            *testing.T
	repoRoot     string
	binDir       string
	serverBin    string
	agentBin     string
	inventoryBin string
	dbURL        string
	dataDir      string
	agentState   string
	webURL       string
	gwURL        string
	webPort      string
	gwPort       string
	hostID       string
	prefix       string
	serverCmd    *exec.Cmd
	agentCmd     *exec.Cmd
	serverOut    *syncBuffer
	agentOut     *syncBuffer
	admin        *http.Client
	listing      *listingServer
	fixtureDir   string
	pool         *pgxpool.Pool
}

func startHarness(t *testing.T) *harness {
	t.Helper()
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Fatalf("docker required: %v", err)
	}
	ensureImage(t, "nginx:alpine")
	ensureImage(t, "busybox:1.37")
	ensureImage(t, "alpine:3.20")

	root := repoRoot(t)
	binDir := t.TempDir()
	h := &harness{
		t:            t,
		repoRoot:     root,
		binDir:       binDir,
		serverBin:    buildBin(t, root, binDir, "haetae-server"),
		agentBin:     buildBin(t, root, binDir, "haetae-agent"),
		inventoryBin: buildBin(t, root, binDir, "haetae-inventory"),
		dataDir:      t.TempDir(),
		agentState:   t.TempDir(),
		fixtureDir:   t.TempDir(),
		serverOut:    &syncBuffer{},
		agentOut:     &syncBuffer{},
		prefix:       "htest-" + shortID(),
		listing:      startListingServer(t),
	}
	_, h.dbURL = storetest.NewWithURL(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, h.dbURL)
	if err != nil {
		t.Fatal(err)
	}
	h.pool = pool
	t.Cleanup(pool.Close)

	h.webPort, h.gwPort = freePort(t), freePort(t)
	h.webURL = "https://127.0.0.1:" + h.webPort
	h.gwURL = "https://127.0.0.1:" + h.gwPort

	h.startServer(nil, true)
	h.bootstrapAdmin()
	h.enrollAndRunAgent(nil)

	t.Cleanup(func() {
		killProcessGroup(h.agentCmd)
		killProcessGroup(h.serverCmd)
		_ = dockerclean.ForceRemove(h.prefix)
		if t.Failed() {
			t.Logf("server output:\n%s", h.serverOut.String())
			t.Logf("agent output:\n%s", h.agentOut.String())
		}
	})
	return h
}

func (h *harness) serverEnv(extra []string) []string {
	base := filterEnv(os.Environ(), aiEnvPrefixes...)
	env := append(base,
		"HAETAE_DATABASE_URL="+h.dbURL,
		"HAETAE_DATA_DIR="+h.dataDir,
		"HAETAE_WEB_ADDR=127.0.0.1:"+h.webPort,
		"HAETAE_WEB_URL="+h.webURL,
		"HAETAE_GATEWAY_ADDR=127.0.0.1:"+h.gwPort,
		"HAETAE_GATEWAY_URL="+h.gwURL,
		"HAETAE_TEST_HOOKS=1",
		"HAETAE_VULN_DB_URL="+h.listing.URL(),
		"HAETAE_VULN_CHECK_EVERY=5s",
		"HAETAE_ALLOW_LOCAL_GIT=1",
	)
	return append(env, extra...)
}

var aiEnvPrefixes = []string{
	"HAETAE_AI_", "OPENAI_", "ANTHROPIC_", "AZURE_OPENAI_", "COHERE_", "MISTRAL_",
}

func filterEnv(in []string, prefixes ...string) []string {
	var out []string
	for _, e := range in {
		key, _, _ := strings.Cut(e, "=")
		skip := false
		for _, p := range prefixes {
			if strings.HasPrefix(key, p) {
				skip = true
				break
			}
		}
		if key == "HAETAE_TEST_HOOKS" || key == "HAETAE_VULN_CHECK_EVERY" ||
			key == "HAETAE_SCAN_DAILY_EVERY" || key == "HAETAE_IMAGECHECK_EVERY" ||
			key == "HAETAE_BRIEFING_NOW" || key == "HAETAE_INVENTORY_BIN" ||
			key == "HAETAE_INVENTORY_TIMEOUT" {
			skip = true
		}
		if !skip {
			out = append(out, e)
		}
	}
	return out
}

func (h *harness) startServer(extra []string, waitSetupCode bool) {
	h.t.Helper()
	h.serverOut = &syncBuffer{}
	h.serverCmd = exec.Command(h.serverBin, "serve")
	h.serverCmd.Env = h.serverEnv(extra)
	h.serverCmd.Stdout, h.serverCmd.Stderr = h.serverOut, h.serverOut
	h.serverCmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := h.serverCmd.Start(); err != nil {
		h.t.Fatal(err)
	}
	waitFor(h.t, 30*time.Second, "web up", func() bool {
		resp, err := insecureClient(nil).Get(h.webURL + "/healthz")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == 200
	})
	if waitSetupCode {
		setupCodeFile := filepath.Join(h.dataDir, "setup-code")
		waitFor(h.t, 10*time.Second, "setup-code file", func() bool {
			_, err := os.Stat(setupCodeFile)
			return err == nil
		})
	}
}

func (h *harness) restartServer(extra []string) {
	h.t.Helper()
	killProcessGroup(h.serverCmd)
	h.startServer(extra, false)
	if status, body := h.api(h.admin, "POST", "/api/login", map[string]string{
		"email": adminEmail, "password": adminPassword,
	}); status != 200 {
		h.t.Fatalf("re-login after restart: %d %s", status, body)
	}
	h.waitHostConnected(45 * time.Second)
}

func (h *harness) bootstrapAdmin() {
	h.t.Helper()
	codeBytes, err := os.ReadFile(filepath.Join(h.dataDir, "setup-code"))
	if err != nil {
		h.t.Fatal(err)
	}
	code := strings.TrimSpace(string(codeBytes))
	h.admin = insecureClient(h.t)
	if status, body := h.api(h.admin, "POST", "/api/setup", map[string]string{
		"setupCode": code, "orgName": "SecurityTest", "email": adminEmail, "password": adminPassword,
	}); status != http.StatusCreated {
		h.t.Fatalf("setup: %d %s", status, body)
	}
	if status, body := h.api(h.admin, "POST", "/api/login", map[string]string{
		"email": adminEmail, "password": adminPassword,
	}); status != 200 {
		h.t.Fatalf("admin login: %d %s", status, body)
	}
}

func (h *harness) enrollAndRunAgent(extraEnv []string) {
	h.t.Helper()
	var enr struct {
		Token   string `json:"token"`
		Command string `json:"command"`
	}
	if status, body := h.api(h.admin, "POST", "/api/hosts/enrollment", map[string]any{
		"name": h.prefix + "-host", "ttlHours": 1,
	}, &enr); status != http.StatusCreated {
		h.t.Fatalf("enrollment: %d %s", status, body)
	}
	caPin := regexp.MustCompile(`--ca-pin '([^']+)'`).FindStringSubmatch(enr.Command)
	if caPin == nil {
		h.t.Fatalf("no CA pin in enrollment command:\n%s", enr.Command)
	}
	enroll := exec.Command(h.agentBin, "enroll",
		"--server", h.gwURL,
		"--token", enr.Token,
		"--ca-pin", caPin[1],
		"--state-dir", h.agentState,
	)
	if out, err := enroll.CombinedOutput(); err != nil {
		h.t.Fatalf("agent enroll: %v\n%s", err, out)
	}
	h.startAgent(extraEnv)
	waitFor(h.t, 30*time.Second, "host connected", func() bool {
		var hosts struct {
			Hosts []struct {
				ID        string `json:"id"`
				Connected bool   `json:"connected"`
			} `json:"hosts"`
		}
		status, _ := h.api(h.admin, "GET", "/api/hosts", nil, &hosts)
		if status == 200 && len(hosts.Hosts) == 1 && hosts.Hosts[0].Connected {
			h.hostID = hosts.Hosts[0].ID
			return true
		}
		return false
	})
}

func (h *harness) startAgent(extraEnv []string) {
	h.t.Helper()
	h.agentOut = &syncBuffer{}
	h.agentCmd = exec.Command(h.agentBin, "run", "--state-dir", h.agentState)
	env := append(filterEnv(os.Environ(), aiEnvPrefixes...),
		"HAETAE_TEST_HOOKS=1",
		"HAETAE_INVENTORY_BIN="+h.inventoryBin,
		"HAETAE_AGENT_HEALTH_WINDOW=2s",
		"HAETAE_AGENT_WATCH_INTERVAL=2s",
		"HAETAE_AGENT_ALLOW_LOCAL_GIT=1",
		"HAETAE_SCAN_DAILY_EVERY=8s",
		"HAETAE_IMAGECHECK_EVERY=8s",
	)
	// Later keys win: drop any base entry overridden by extraEnv.
	env = mergeEnv(env, extraEnv...)
	h.agentCmd.Env = env
	h.agentCmd.Stdout, h.agentCmd.Stderr = h.agentOut, h.agentOut
	h.agentCmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := h.agentCmd.Start(); err != nil {
		h.t.Fatal(err)
	}
}

func mergeEnv(base []string, override ...string) []string {
	keys := map[string]bool{}
	for _, e := range override {
		k, _, _ := strings.Cut(e, "=")
		keys[k] = true
	}
	out := make([]string, 0, len(base)+len(override))
	for _, e := range base {
		k, _, _ := strings.Cut(e, "=")
		if keys[k] {
			continue
		}
		out = append(out, e)
	}
	return append(out, override...)
}

func (h *harness) restartAgent(extraEnv []string) {
	h.t.Helper()
	killProcessGroup(h.agentCmd)
	h.startAgent(extraEnv)
	h.waitHostConnected(45 * time.Second)
}

func (h *harness) waitHostConnected(timeout time.Duration) {
	h.t.Helper()
	waitFor(h.t, timeout, "host connected", func() bool {
		var hosts struct {
			Hosts []struct {
				Connected bool `json:"connected"`
			} `json:"hosts"`
		}
		status, _ := h.api(h.admin, "GET", "/api/hosts", nil, &hosts)
		return status == 200 && len(hosts.Hosts) == 1 && hosts.Hosts[0].Connected
	})
}

func (h *harness) api(c *http.Client, method, path string, body any, out ...any) (int, string) {
	h.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			h.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	} else if method != http.MethodGet && method != http.MethodHead {
		rd = bytes.NewReader([]byte("{}"))
	}
	req, err := http.NewRequest(method, h.webURL+path, rd)
	if err != nil {
		h.t.Fatal(err)
	}
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Haetae-Request", "1")
	}
	resp, err := c.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if len(out) > 0 && out[0] != nil && resp.StatusCode < 300 {
		if err := json.Unmarshal(b, out[0]); err != nil {
			h.t.Fatalf("%s %s: decode: %v\n%s", method, path, err, b)
		}
	}
	return resp.StatusCode, string(b)
}

func (h *harness) assertNoAIEnv() {
	h.t.Helper()
	for _, e := range h.serverCmd.Env {
		key, _, _ := strings.Cut(e, "=")
		for _, p := range aiEnvPrefixes {
			if strings.HasPrefix(key, p) {
				h.t.Fatalf("server env contains AI var %s", key)
			}
		}
	}
}

func (h *harness) runContainer(nameSuffix string, args ...string) (name, id string) {
	h.t.Helper()
	name = h.prefix + "-" + nameSuffix
	_ = exec.Command("docker", "rm", "-f", name).Run()
	cmdArgs := append([]string{"run", "-d", "--name", name}, args...)
	out, err := exec.Command("docker", cmdArgs...).CombinedOutput()
	if err != nil {
		h.t.Fatalf("docker run %s: %v\n%s", name, err, out)
	}
	id = strings.TrimSpace(string(out))
	h.t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_ = exec.CommandContext(ctx, "docker", "rm", "-f", name).Run()
	})
	return name, id
}

func (h *harness) waitContainerInAPI(cidPrefix string, timeout time.Duration) map[string]any {
	h.t.Helper()
	var found map[string]any
	waitFor(h.t, timeout, "container in API "+cidPrefix, func() bool {
		var out struct {
			Containers []map[string]any `json:"containers"`
		}
		status, _ := h.api(h.admin, "GET", "/api/hosts/"+h.hostID+"/containers", nil, &out)
		if status != 200 {
			return false
		}
		for _, c := range out.Containers {
			id, _ := c["id"].(string)
			if id == "" {
				id, _ = c["containerId"].(string)
			}
			if strings.HasPrefix(id, cidPrefix) || strings.HasPrefix(cidPrefix, id) {
				state, _ := c["state"].(string)
				if strings.EqualFold(state, "running") {
					found = c
					return true
				}
			}
		}
		return false
	})
	return found
}

func (h *harness) waitVulnFinding(cid string, vulnID string, timeout time.Duration) (map[string]any, time.Duration) {
	h.t.Helper()
	start := time.Now()
	var found map[string]any
	waitFor(h.t, timeout, "finding "+vulnID, func() bool {
		var out struct {
			Containers []map[string]any `json:"containers"`
		}
		status, _ := h.api(h.admin, "GET", "/api/hosts/"+h.hostID+"/vulnerabilities", nil, &out)
		if status != 200 {
			return false
		}
		for _, c := range out.Containers {
			id, _ := c["containerId"].(string)
			if !strings.HasPrefix(id, cid) && !strings.HasPrefix(cid, id) {
				continue
			}
			findings, _ := c["findings"].([]any)
			for _, raw := range findings {
				f, _ := raw.(map[string]any)
				if f["vulnId"] == vulnID {
					found = c
					return true
				}
			}
		}
		return false
	})
	return found, time.Since(start)
}

func (h *harness) countScans(trigger string) int {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var n int
	err := h.pool.QueryRow(ctx,
		`SELECT count(*) FROM scans WHERE host_id = $1::uuid AND trigger = $2`,
		h.hostID, trigger,
	).Scan(&n)
	if err != nil {
		h.t.Fatalf("count scans %s: %v", trigger, err)
	}
	return n
}

func (h *harness) countFindings(imageID string) int {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var n int
	err := h.pool.QueryRow(ctx,
		`SELECT count(*) FROM image_findings WHERE image_id = $1`, imageID,
	).Scan(&n)
	if err != nil {
		h.t.Fatalf("count findings: %v", err)
	}
	return n
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Clean(filepath.Join(wd, "../.."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repo root from %s: %v", wd, err)
	}
	return root
}

func buildBin(t *testing.T, repoRoot, binDir, name string) string {
	t.Helper()
	bin := filepath.Join(binDir, name)
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/"+name)
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", name, err, out)
	}
	return bin
}

func ensureImage(t *testing.T, ref string) {
	t.Helper()
	if exec.Command("docker", "image", "inspect", ref).Run() == nil {
		return
	}
	t.Logf("pulling %s", ref)
	if out, err := exec.Command("docker", "pull", ref).CombinedOutput(); err != nil {
		t.Fatalf("docker pull %s: %v\n%s", ref, err, out)
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	return testports.Port(t)
}

func shortID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func insecureClient(t *testing.T) *http.Client {
	jar, err := cookiejar.New(nil)
	if err != nil {
		if t != nil {
			t.Fatal(err)
		}
		panic(err)
	}
	return &http.Client{
		Jar: jar,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test: internal CA
		},
		Timeout: 30 * time.Second,
	}
}

// waitScanOK waits until the latest scan of a container is ok, and its match
// too when withMatch is set. A timeout shows what the server said last.
func (h *harness) waitScanOK(cidPrefix string, timeout time.Duration, what string, withMatch bool) {
	h.t.Helper()
	last := "no answer from the API"
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		var out struct {
			Containers []map[string]any `json:"containers"`
		}
		status, _ := h.api(h.admin, "GET", "/api/hosts/"+h.hostID+"/vulnerabilities", nil, &out)
		if status != 200 {
			last = fmt.Sprintf("HTTP %d", status)
			continue
		}
		last = fmt.Sprintf("container not among %d", len(out.Containers))
		for _, c := range out.Containers {
			if !strings.HasPrefix(containerIDField(c), cidPrefix) {
				continue
			}
			scan, _ := c["scan"].(map[string]any)
			match, _ := c["match"].(map[string]any)
			last = fmt.Sprintf("scan=%v match=%v", scan, match)
			if scan["status"] == "ok" && (!withMatch || match["status"] == "ok") {
				return
			}
		}
	}
	h.t.Fatalf("timed out after %s waiting for ok scan of %s; last: %s", timeout, what, last)
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", timeout, what)
}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	_, _ = cmd.Process.Wait()
}

type syncBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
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

func measure(t *testing.T, name string, d time.Duration) {
	t.Helper()
	t.Logf("MEASURE %s=%s", name, d.Round(time.Millisecond))
}

func containerIDField(c map[string]any) string {
	if id, ok := c["containerId"].(string); ok && id != "" {
		return id
	}
	if id, ok := c["id"].(string); ok {
		return id
	}
	return ""
}

func shortCID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

var _ = fmt.Sprintf // keep fmt available for scenario files
