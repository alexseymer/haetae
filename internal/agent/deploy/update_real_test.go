//go:build deploy

package deploy_test

// These tests run the agent's update (HandleUpdate) against a real Docker
// daemon, the real docker and docker compose CLIs, a real Compose project with
// a named volume and a real local registry. Everything else in this package
// uses a fake runner; this is what shows that the commands it builds work.

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alexseymer/haetae/internal/agent/deploy"
	"github.com/alexseymer/haetae/internal/agent/dockerapi"
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
	"github.com/alexseymer/haetae/internal/testports"
)

// The package TestMain removes and checks everything named htest-.
const realPrefix = "htest-updreal"

var pushedDigest = regexp.MustCompile(`digest: (sha256:[0-9a-f]{64})`)

type realEnv struct {
	t        *testing.T
	registry string // host:port of the local registry
	project  string
	dir      string
	state    string // the agent's state directory, one for the whole test as for a real agent
	compose  string // path of compose.yaml
	repo     string // registry/app
}

func (e *realEnv) docker(args ...string) string {
	e.t.Helper()
	cmd := exec.Command("docker", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		e.t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// build makes an image. good controls whether /ok exists; the project's
// healthcheck is `test -f /ok`, so a build without it never gets healthy.
func (e *realEnv) build(version string, good bool) string {
	e.t.Helper()
	dir := e.t.TempDir()
	dockerfile := "FROM busybox:1.37\nARG V\nARG GOOD\n" +
		"RUN echo \"$V\" > /version && if [ \"$GOOD\" = 1 ]; then touch /ok; fi\n" +
		"LABEL org.opencontainers.image.version=\"$V\"\n"
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(dockerfile), 0o600); err != nil {
		e.t.Fatal(err)
	}
	good1 := "0"
	if good {
		good1 = "1"
	}
	tag := e.repo + ":" + version
	e.docker("build", "-q", "--build-arg", "V="+version, "--build-arg", "GOOD="+good1, "-t", tag, dir)
	return tag
}

// push pushes tag and returns the digest the registry reports.
func (e *realEnv) push(tag string) string {
	e.t.Helper()
	out := e.docker("push", tag)
	m := pushedDigest.FindStringSubmatch(out)
	if m == nil {
		e.t.Fatalf("no digest in push output:\n%s", out)
	}
	return m[1]
}

func (e *realEnv) containerID() string {
	e.t.Helper()
	id := e.docker("compose", "-p", e.project, "-f", e.compose, "ps", "-q", "app")
	if id == "" || strings.Contains(id, "\n") {
		e.t.Fatalf("want one container, got %q", id)
	}
	return id
}

func (e *realEnv) runningDigest(cid string) string {
	e.t.Helper()
	imgID := e.docker("inspect", "--format", "{{.Image}}", cid)
	out := e.docker("image", "inspect", "--format", "{{range .RepoDigests}}{{println .}}{{end}}", imgID)
	for _, line := range strings.Split(out, "\n") {
		if i := strings.LastIndex(line, "@"); i >= 0 && strings.HasPrefix(line, e.repo+"@") {
			return line[i+1:]
		}
	}
	e.t.Fatalf("no repo digest for %s in %q", imgID, out)
	return ""
}

type collected struct {
	mu     sync.Mutex
	events []*agentv1.UpdateEvent
}

func (c *collected) add(ev *agentv1.UpdateEvent) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, ev)
}

func (c *collected) phases() []agentv1.UpdatePhase {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]agentv1.UpdatePhase, 0, len(c.events))
	for _, ev := range c.events {
		out = append(out, ev.GetPhase())
	}
	return out
}

func (c *collected) last() *agentv1.UpdateEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.events) == 0 {
		return nil
	}
	return c.events[len(c.events)-1]
}

func phaseNames(ps []agentv1.UpdatePhase) string {
	names := make([]string, len(ps))
	for i, p := range ps {
		names[i] = strings.TrimPrefix(p.String(), "UPDATE_PHASE_")
	}
	return strings.Join(names, " > ")
}

func newRealEnv(t *testing.T) *realEnv {
	t.Helper()
	// This test is built only with -tags deploy and run on purpose
	// (make test-update-real). A missing tool is a failure, not a skip: a
	// skipped run would read as green and hide a regression.
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatalf("docker is not available: %v", err)
	}
	if out, err := exec.Command("docker", "compose", "version").CombinedOutput(); err != nil {
		t.Fatalf("docker compose is not available: %v\n%s", err, out)
	}
	for _, img := range []string{"busybox:1.37", "registry:2"} {
		if out, err := exec.Command("docker", "image", "inspect", img).CombinedOutput(); err != nil {
			t.Fatalf("%s is not in the local image store (make test-update-real pulls it): %v\n%s", img, err, out)
		}
	}
	suffix := fmt.Sprintf("%d", time.Now().UnixNano()%1_000_000_000)
	e := &realEnv{t: t, project: realPrefix + suffix, dir: t.TempDir(), state: t.TempDir()}
	port := testports.Port(t)
	e.registry = "127.0.0.1:" + port
	e.repo = e.registry + "/" + realPrefix + "-app"
	regName := realPrefix + "-registry-" + suffix

	e.docker("run", "-d", "--rm", "--name", regName, "-p", "127.0.0.1:"+port+":5000", "registry:2")
	t.Cleanup(func() {
		// Failures are logged: the package TestMain (dockerclean) also checks that
		// nothing named htest- is left, and fails the run if something is.
		run := func(args ...string) {
			if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
				t.Logf("cleanup: docker %s: %v\n%s", strings.Join(args, " "), err, out)
			}
		}
		run("compose", "-p", e.project, "-f", e.compose, "down", "-v", "--remove-orphans", "-t", "1")
		run("rm", "-f", regName)
		for _, tag := range []string{"1", "2", "3", "4", "latest"} {
			_ = exec.Command("docker", "rmi", "-f", e.repo+":"+tag).Run()
		}
		// Images pulled by digest keep no tag; remove anything of this repo.
		out, _ := exec.Command("docker", "images", "--format", "{{.ID}}", e.repo).Output()
		for _, id := range strings.Fields(string(out)) {
			run("rmi", "-f", id)
		}
	})
	deadline := time.Now().Add(30 * time.Second)
	for {
		resp, err := http.Get("http://" + e.registry + "/v2/") //nolint:noctx // test helper polling a local registry
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("registry did not come up: %v", err)
		}
		time.Sleep(300 * time.Millisecond)
	}

	// The project is reached through a symlink, as a project directory often is
	// (a deploy path that points at a release directory). The agent resolves it.
	link := filepath.Join(t.TempDir(), "project")
	if err := os.Symlink(e.dir, link); err != nil {
		t.Fatal(err)
	}
	e.compose = filepath.Join(link, "compose.yaml")
	compose := fmt.Sprintf(`services:
  app:
    image: %s:latest
    command: ["sh", "-c", "trap 'exit 0' TERM; while true; do sleep 1; done"]
    healthcheck:
      test: ["CMD", "test", "-f", "/ok"]
      interval: 1s
      timeout: 3s
      retries: 3
      start_period: 1s
    volumes:
      - data:/data
volumes:
  data: {}
`, e.repo)
	if err := os.WriteFile(e.compose, []byte(compose), 0o600); err != nil {
		t.Fatal(err)
	}
	return e
}

// wantImageRefLabel checks that an updated container is pinned to a digest and
// still names the Compose file reference, which the image check follows.
func (e *realEnv) wantImageRefLabel(cid string) {
	e.t.Helper()
	if got := e.docker("inspect", "--format", "{{.Config.Image}}", cid); !strings.Contains(got, "@sha256:") {
		e.t.Fatalf("container image %q is not pinned to a digest", got)
	}
	got := e.docker("inspect", "--format", `{{index .Config.Labels "io.haetae.image-ref"}}`, cid)
	if want := e.repo + ":latest"; got != want {
		e.t.Fatalf("image-ref label %q, want %q", got, want)
	}
	pin := e.docker("inspect", "--format", `{{index .Config.Labels "io.haetae.pinned-digest"}}`, cid)
	if img := e.docker("inspect", "--format", "{{.Config.Image}}", cid); !strings.HasSuffix(img, "@"+pin) {
		e.t.Fatalf("pinned-digest label %q does not match image %q", pin, img)
	}
}

func (e *realEnv) manager(c *collected) *deploy.Manager {
	m := deploy.New(deploy.Config{
		StateDir:   e.state,
		Runner:     deploy.ExecRunner{StateDir: e.state},
		Inspect:    dockerapi.New("/var/run/docker.sock"),
		UpdateEmit: c.add,
		Redact: func(_ context.Context, lines []string) ([]string, error) {
			return lines, nil
		},
	})
	e.t.Cleanup(m.Close)
	return m
}

func (e *realEnv) update(m *deploy.Manager, cid, running, candidate, runID string, healthSeconds uint32) *agentv1.CommandResult {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	return m.HandleUpdate(ctx, &agentv1.Command{
		Id: "cmd-" + runID,
		Kind: &agentv1.Command_UpdateService{UpdateService: &agentv1.UpdateService{
			RunId: runID, ContainerId: cid, ImageRef: e.repo + ":latest",
			RunningDigest: running, CandidateDigest: candidate, HealthSeconds: healthSeconds,
		}},
	})
}

// redeploy is what a person does with their own Compose file: it points the
// project at tag and recreates the container, so the Compose labels name the
// real file again (an update leaves the labels pointing at its own files).
func (e *realEnv) redeploy(tag string) string {
	e.t.Helper()
	e.docker("tag", tag, e.repo+":latest")
	e.docker("compose", "-p", e.project, "-f", e.compose, "up", "-d", "--force-recreate", "--wait", "--wait-timeout", "60")
	return e.containerID()
}

// TestUpdateRealDocker walks one service through a good update, a bad update
// that must roll back, a second update after an update, and a refusal because
// the Compose file has drifted. Each part starts from a fresh redeploy so a
// failure in one does not hide the others.
func TestUpdateRealDocker(t *testing.T) {
	e := newRealEnv(t)

	v1 := e.build("1", true)
	d1 := e.push(v1)
	e.docker("tag", v1, e.repo+":latest")
	e.docker("compose", "-p", e.project, "-f", e.compose, "up", "-d", "--wait", "--wait-timeout", "60")
	cid := e.containerID()
	if got := e.runningDigest(cid); got != d1 {
		t.Fatalf("start digest %s, want %s", got, d1)
	}
	// Data in the named volume must survive every update and rollback.
	volume := e.project + "_data"
	e.docker("run", "--rm", "-v", volume+":/data", "busybox:1.37", "sh", "-c", "echo keep > /data/marker")
	volumeIntact := func(when string) {
		t.Helper()
		got := e.docker("run", "--rm", "-v", volume+":/data", "busybox:1.37", "cat", "/data/marker")
		if got != "keep" {
			t.Fatalf("%s: volume content %q, want keep", when, got)
		}
	}

	v2 := e.build("2", true)
	d2 := e.push(v2)
	v3 := e.build("3", false) // never gets healthy: /ok is missing
	d3 := e.push(v3)
	v4 := e.build("4", true)
	d4 := e.push(v4)

	t.Run("good update", func(t *testing.T) {
		c := &collected{}
		m := e.manager(c)
		res := e.update(m, cid, d1, d2, "run-good", 60)
		if res.GetError() != "" {
			t.Fatalf("result error %q; events %s; last %+v", res.GetError(), phaseNames(c.phases()), c.last())
		}
		want := "PULLING > STARTING > HEALTHY"
		if got := phaseNames(c.phases()); got != want {
			t.Fatalf("phases %q, want %q; last %+v", got, want, c.last())
		}
		cid2 := e.containerID()
		if got := e.runningDigest(cid2); got != d2 {
			t.Fatalf("running digest %s, want %s", got, d2)
		}
		if got := e.docker("exec", cid2, "cat", "/version"); got != "2" {
			t.Fatalf("version in container %q, want 2", got)
		}
		e.wantImageRefLabel(cid2)
		volumeIntact("after the good update")
	})

	t.Run("bad update rolls back", func(t *testing.T) {
		cid = e.redeploy(v2)
		c := &collected{}
		m := e.manager(c)
		res := e.update(m, cid, d2, d3, "run-bad", 20)
		if res.GetError() == "" {
			t.Fatalf("a failed update reported no error; events %s", phaseNames(c.phases()))
		}
		want := "PULLING > STARTING > ROLLING_BACK > ROLLED_BACK"
		if got := phaseNames(c.phases()); got != want {
			t.Fatalf("phases %q, want %q; last %+v", got, want, c.last())
		}
		cid3 := e.containerID()
		if got := e.runningDigest(cid3); got != d2 {
			t.Fatalf("after the rollback the service runs %s, want %s", got, d2)
		}
		if state := e.docker("inspect", "--format", "{{.State.Health.Status}}", cid3); state != "healthy" {
			t.Fatalf("health after the rollback is %q", state)
		}
		e.wantImageRefLabel(cid3)
		volumeIntact("after the rollback")
	})

	t.Run("a second update after an update", func(t *testing.T) {
		// The rollback above, like any update, recreated the container with the
		// agent's own files. The next update must still find the real ones.
		c := &collected{}
		m := e.manager(c)
		res := e.update(m, e.containerID(), d2, d4, "run-second", 60)
		if res.GetError() != "" {
			t.Fatalf("result error %q; events %s; last %+v", res.GetError(), phaseNames(c.phases()), c.last())
		}
		if got := phaseNames(c.phases()); got != "PULLING > STARTING > HEALTHY" {
			t.Fatalf("phases %q; last %+v", got, c.last())
		}
		if got := e.runningDigest(e.containerID()); got != d4 {
			t.Fatalf("running digest %s, want %s", got, d4)
		}
		volumeIntact("after the second update")
	})

	t.Run("a drifted compose file is refused before any change", func(t *testing.T) {
		cid = e.redeploy(v2)
		before := e.runningDigest(cid)
		original, err := os.ReadFile(e.compose)
		if err != nil {
			t.Fatal(err)
		}
		drifted := strings.Replace(string(original), "    volumes:\n", "    privileged: true\n    volumes:\n", 1)
		if err := os.WriteFile(e.compose, []byte(drifted), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.WriteFile(e.compose, original, 0o600) })

		c := &collected{}
		m := e.manager(c)
		res := e.update(m, cid, d2, d3, "run-drift", 20)
		if res.GetError() == "" {
			t.Fatalf("a drifted file was not refused; events %s", phaseNames(c.phases()))
		}
		if last := c.last(); last == nil || last.GetPhase() != agentv1.UpdatePhase_UPDATE_PHASE_REFUSED {
			t.Fatalf("last event %+v, want REFUSED (phases %s)", last, phaseNames(c.phases()))
		}
		if got := e.runningDigest(e.containerID()); got != before {
			t.Fatalf("a refused update changed the service: %s, want %s", got, before)
		}
		volumeIntact("after the refusal")
	})
}
