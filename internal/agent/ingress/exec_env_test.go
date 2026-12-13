package ingress

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestDockerHostHelperProcess is the child used by DockerHost ExecRunner tests.
func TestDockerHostHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	os.Stdout.WriteString("DOCKER_HOST=" + os.Getenv("DOCKER_HOST") + "\n")
	os.Exit(0)
}

func TestExecRunnerDockerHostConfigured(t *testing.T) {
	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	t.Setenv("DOCKER_HOST", "unix:///var/run/docker.sock")
	r := ExecRunner{DockerHost: "unix:///run/haetae/deploy.sock"}
	var stdout strings.Builder
	err := r.Run(context.Background(), os.Args[0], []string{"-test.run=^TestDockerHostHelperProcess$", "--"}, func(line string) {
		stdout.WriteString(line)
		stdout.WriteByte('\n')
	})
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			t.Fatalf("exit=%d out=%q err=%v", ee.ExitCode(), stdout.String(), err)
		}
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "DOCKER_HOST=unix:///run/haetae/deploy.sock") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestExecRunnerDockerHostUnset(t *testing.T) {
	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	_ = os.Unsetenv("DOCKER_HOST")
	r := ExecRunner{}
	var stdout strings.Builder
	err := r.Run(context.Background(), os.Args[0], []string{"-test.run=^TestDockerHostHelperProcess$", "--"}, func(line string) {
		stdout.WriteString(line)
		stdout.WriteByte('\n')
	})
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(stdout.String())
	if line != "DOCKER_HOST=" {
		t.Fatalf("stdout = %q, want empty DOCKER_HOST when not configured", stdout.String())
	}
}
