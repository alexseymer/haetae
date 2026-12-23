//go:build deploy

package deploy_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
)

// policyUpdate is an update as a policy starts it.
func (e *realEnv) policyUpdate(cid, running, candidate, runID string) *collected {
	e.t.Helper()
	c := &collected{}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	e.manager(c).HandleUpdate(ctx, &agentv1.Command{
		Id: "cmd-" + runID,
		Kind: &agentv1.Command_UpdateService{UpdateService: &agentv1.UpdateService{
			RunId: runID, ContainerId: cid, ImageRef: e.repo + ":latest",
			RunningDigest: running, CandidateDigest: candidate, HealthSeconds: 60,
			RequireHealthCheck: true,
		}},
	})
	return c
}

// write replaces a file next to compose.yaml.
func (e *realEnv) write(name, text string) {
	e.t.Helper()
	if err := os.WriteFile(filepath.Join(e.dir, name), []byte(text), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func wantPhases(t *testing.T, c *collected, want string) {
	t.Helper()
	if got := phaseNames(c.phases()); got != want {
		t.Fatalf("phases %q, want %q; last %+v", got, want, c.last())
	}
}

// TestUpdateRealDockerInputs shows what an update does when more than the image
// would change: the hash labels and the errors come from the installed Compose.
func TestUpdateRealDockerInputs(t *testing.T) {
	e := newRealEnv(t)
	base, err := os.ReadFile(e.compose)
	if err != nil {
		t.Fatal(err)
	}
	// depends_on matters: Compose 2.26 hashes it, but not after `up --no-deps`.
	project := strings.Replace(string(base), "    healthcheck:\n",
		"    env_file: app.env\n    depends_on:\n      dep:\n        condition: service_started\n    healthcheck:\n", 1)
	project = strings.Replace(project, "\nvolumes:\n", `
  dep:
    image: busybox:1.37
    command: ["sh", "-c", "trap 'exit 0' TERM; while true; do sleep 1; done"]
volumes:
`, 1)
	const envFile = "GREETING=first\nPRICE=5$$7\n"
	reset := func() {
		e.write("compose.yaml", project)
		e.write("app.env", envFile)
	}
	reset()

	v1 := e.build("1", true)
	d1 := e.push(v1)
	d2 := e.push(e.build("2", true))
	d4 := e.push(e.build("4", true))

	t.Run("policy updates twice in a row", func(t *testing.T) {
		wantPhases(t, e.policyUpdate(e.redeploy(v1), d1, d2, "run-p1"), "PULLING > STARTING > HEALTHY")
		wantPhases(t, e.policyUpdate(e.containerID(), d2, d4, "run-p2"), "PULLING > STARTING > HEALTHY")
		if got := e.runningDigest(e.containerID()); got != d4 {
			t.Fatalf("running digest %s, want %s", got, d4)
		}
	})

	changes := map[string]func(){
		"env_file value": func() { e.write("app.env", "GREETING=changed-value\nPRICE=5$$7\n") },
		"environment": func() {
			e.write("compose.yaml", strings.Replace(project, "    env_file:", "    environment:\n      GREETING: changed-value\n    env_file:", 1))
		},
		"command": func() { e.write("compose.yaml", strings.Replace(project, "sleep 1", "sleep 2", 1)) },
		"entrypoint": func() {
			e.write("compose.yaml", strings.Replace(project, "    env_file:", "    entrypoint: [\"env\"]\n    env_file:", 1))
		},
		"user": func() {
			e.write("compose.yaml", strings.Replace(project, "    env_file:", "    user: \"1000\"\n    env_file:", 1))
		},
		"labels": func() {
			e.write("compose.yaml", strings.Replace(project, "    env_file:", "    labels:\n      a: changed-value\n    env_file:", 1))
		},
	}
	refused := func(t *testing.T, c *collected, before string) {
		t.Helper()
		wantPhases(t, c, "REFUSED")
		if d := c.last().GetDetail(); !strings.Contains(d, "changed since the container was started") || strings.Contains(d, "changed-value") {
			t.Fatalf("detail %q", d)
		}
		if got := e.containerID(); got != before {
			t.Fatalf("a refused update replaced the container")
		}
	}
	fresh := e.redeploy(v1)
	for name, change := range changes {
		t.Run("policy refuses a changed "+name, func(t *testing.T) {
			reset()
			change()
			refused(t, e.policyUpdate(fresh, d1, d2, "run-changed"), fresh)
		})
	}

	t.Run("policy refuses a change after an update", func(t *testing.T) {
		reset()
		wantPhases(t, e.policyUpdate(e.redeploy(v1), d1, d2, "run-a1"), "PULLING > STARTING > HEALTHY")
		changes["env_file value"]()
		cid := e.containerID()
		refused(t, e.policyUpdate(cid, d2, d4, "run-a2"), cid)
	})

	t.Run("a person's update applies the change and says so", func(t *testing.T) {
		reset()
		cid := e.redeploy(v1)
		changes["env_file value"]()
		c := &collected{}
		e.update(e.manager(c), cid, d1, d2, "run-manual", 60)
		wantPhases(t, c, "PULLING > STARTING > HEALTHY")
		if d := c.last().GetDetail(); !strings.Contains(d, "changed since the container was started") || strings.Contains(d, "changed-value") {
			t.Fatalf("detail %q", d)
		}
	})

	t.Run("a remote include or extends is refused without a connection", func(t *testing.T) {
		reset()
		t.Cleanup(reset) // the project cleanup reads compose.yaml
		cid := e.redeploy(v1)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		var hits atomic.Int32
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				hits.Add(1)
				_ = conn.Close()
			}
		}()
		t.Cleanup(func() { _ = ln.Close() })
		// The project's own .env must not be able to allow it again.
		e.write(".env", "COMPOSE_EXPERIMENTAL_GIT_REMOTE=true\nCOMPOSE_EXPERIMENTAL_OCI_REMOTE=true\n")
		t.Cleanup(func() { _ = os.Remove(filepath.Join(e.dir, ".env")) })

		git := fmt.Sprintf("http://%s/x.git", ln.Addr())
		oci := fmt.Sprintf("oci://%s/x:1", ln.Addr())
		for name, text := range map[string]string{
			"include git": "include:\n  - " + git + "\n" + project,
			"include oci": "include:\n  - " + oci + "\n" + project,
			"extends git": strings.Replace(project, "    env_file:", "    extends:\n      file: "+git+"\n      service: app\n    env_file:", 1),
			"extends oci": strings.Replace(project, "    env_file:", "    extends:\n      file: "+oci+"\n      service: app\n    env_file:", 1),
		} {
			e.write("compose.yaml", text)
			hits.Store(0)
			for _, c := range []*collected{
				e.policyUpdate(cid, d1, d2, "run-remote-p"),
				func() *collected {
					c := &collected{}
					e.update(e.manager(c), cid, d1, d2, "run-remote-m", 60)
					return c
				}(),
			} {
				wantPhases(t, c, "REFUSED")
				if d := c.last().GetDetail(); !strings.Contains(d, "from the network") {
					t.Fatalf("%s: detail %q", name, d)
				}
			}
			if n := hits.Load(); n != 0 {
				t.Fatalf("%s: %d connections during a refused update", name, n)
			}
			// Without the agent's setting the same file does connect, so the
			// zero above means something.
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			cmd := exec.CommandContext(ctx, "docker", "compose", "-p", e.project, "-f", e.compose, "config", "-q")
			cmd.Env = append(os.Environ(), "COMPOSE_EXPERIMENTAL_GIT_REMOTE=true", "COMPOSE_EXPERIMENTAL_OCI_REMOTE=true")
			out, err := cmd.CombinedOutput()
			cancel()
			if err == nil || hits.Load() == 0 {
				t.Fatalf("%s: control run did not connect (err %v): %s", name, err, out)
			}
		}
		reset()
		if got := e.containerID(); got != cid {
			t.Fatal("a refused update replaced the container")
		}
	})
}
