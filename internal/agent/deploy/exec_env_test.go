package deploy

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const canaryEnv = "HAETAE_CANARY_SECRET"
const canaryVal = "should-not-leak-into-child"

// TestHelperProcess is the child used by TestExecRunnerMinimalEnv.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, canaryEnv+"=") {
			os.Stderr.WriteString("CANARY_PRESENT\n")
			os.Exit(2)
		}
	}
	os.Stdout.WriteString("OK\n")
	os.Exit(0)
}

func TestExecRunnerMinimalEnv(t *testing.T) {
	t.Setenv(canaryEnv, canaryVal)
	state := t.TempDir()
	r := ExecRunner{StateDir: state}

	var stdout strings.Builder
	err := r.Run(context.Background(), Cmd{
		Name: os.Args[0],
		Args: []string{"-test.run=TestHelperProcess", "--"},
		Env:  []string{"GO_WANT_HELPER_PROCESS=1"},
		Stdout: func(line string) {
			stdout.WriteString(line)
			stdout.WriteByte('\n')
		},
	})
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			t.Fatalf("child saw canary or failed: exit=%d out=%q err=%v", ee.ExitCode(), stdout.String(), err)
		}
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "OK") {
		t.Fatalf("stdout = %q", stdout.String())
	}
	home := filepath.Join(state, "home")
	fi, err := os.Stat(home)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o777 != 0o700 {
		t.Fatalf("home mode = %o, want 0700", fi.Mode().Perm())
	}
}

func TestExecRunnerDockerHostConfigured(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///var/run/docker.sock")
	r := ExecRunner{StateDir: t.TempDir(), DockerHost: "unix:///run/haetae/deploy.sock"}
	env, err := r.minimalEnv(nil)
	if err != nil {
		t.Fatal(err)
	}
	got := envValue(env, "DOCKER_HOST")
	if got != "unix:///run/haetae/deploy.sock" {
		t.Fatalf("DOCKER_HOST = %q, want configured proxy", got)
	}
}

func TestExecRunnerConfiguredHostIgnoresInherited(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///var/run/docker.sock")
	t.Setenv("DOCKER_CONTEXT", "x")
	t.Setenv("DOCKER_CONFIG", "/tmp/not-the-docker-config")
	r := ExecRunner{StateDir: t.TempDir(), DockerHost: "unix:///run/haetae/deploy.sock"}
	var stdout strings.Builder
	err := r.Run(context.Background(), Cmd{
		Name: os.Args[0],
		Args: []string{"-test.run=^TestDockerEnvHelperProcess$", "--"},
		Env:  []string{"GO_WANT_HELPER_PROCESS=1"},
		Stdout: func(line string) {
			stdout.WriteString(line)
			stdout.WriteByte('\n')
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := stdout.String()
	if !strings.Contains(got, "DOCKER_HOST=unix:///run/haetae/deploy.sock\n") {
		t.Fatalf("stdout = %q", got)
	}
	if strings.Contains(got, "unix:///var/run/docker.sock") || strings.Contains(got, "DOCKER_CONTEXT=x") || strings.Contains(got, "DOCKER_CONFIG=/tmp/not-the-docker-config") {
		t.Fatalf("child inherited docker env: %q", got)
	}
}

func TestDockerEnvHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	os.Stdout.WriteString("DOCKER_HOST=" + os.Getenv("DOCKER_HOST") + "\n")
	os.Stdout.WriteString("DOCKER_CONTEXT=" + os.Getenv("DOCKER_CONTEXT") + "\n")
	os.Stdout.WriteString("DOCKER_CONFIG=" + os.Getenv("DOCKER_CONFIG") + "\n")
	os.Exit(0)
}

func TestExecRunnerDockerHostUnset(t *testing.T) {
	t.Setenv("DOCKER_HOST", "")
	_ = os.Unsetenv("DOCKER_HOST")
	r := ExecRunner{StateDir: t.TempDir()}
	env, err := r.minimalEnv(nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := envValue(env, "DOCKER_HOST"); got != "" {
		t.Fatalf("DOCKER_HOST = %q, want unset when not configured", got)
	}

	// Set but empty: LookupEnv reports the key, and the child must not receive it.
	t.Setenv("DOCKER_HOST", "")
	env, err = r.minimalEnv(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range env {
		if e == "DOCKER_HOST" || strings.HasPrefix(e, "DOCKER_HOST=") {
			t.Fatalf("DOCKER_HOST is in the child environment: %q", e)
		}
	}
}

func envValue(env []string, key string) string {
	prefix := key + "="
	for _, e := range env {
		if strings.HasPrefix(e, prefix) {
			return strings.TrimPrefix(e, prefix)
		}
	}
	return ""
}
