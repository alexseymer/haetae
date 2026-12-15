package ingress

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeEnvScript(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "env.sh")
	body := "#!/bin/sh\nprintf 'DOCKER_HOST=%s\\n' \"$DOCKER_HOST\"\nprintf 'DOCKER_CONTEXT=%s\\n' \"$DOCKER_CONTEXT\"\nprintf 'DOCKER_CONFIG=%s\\n' \"$DOCKER_CONFIG\"\n"
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestExecRunnerDockerHostConfigured(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///var/run/docker.sock")
	t.Setenv("DOCKER_CONTEXT", "x")
	t.Setenv("DOCKER_CONFIG", "/tmp/not-the-docker-config")
	r := ExecRunner{DockerHost: "unix:///run/haetae/deploy.sock"}
	var stdout strings.Builder
	err := r.Run(context.Background(), writeEnvScript(t), nil, func(line string) {
		stdout.WriteString(line)
		stdout.WriteByte('\n')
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

func TestExecRunnerDockerHostUnset(t *testing.T) {
	_ = os.Unsetenv("DOCKER_HOST")
	r := ExecRunner{}
	var stdout strings.Builder
	err := r.Run(context.Background(), writeEnvScript(t), nil, func(line string) {
		stdout.WriteString(line)
		stdout.WriteByte('\n')
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "DOCKER_HOST=\n") {
		t.Fatalf("stdout = %q, want empty DOCKER_HOST when not configured", stdout.String())
	}
	if strings.Contains(stdout.String(), "DOCKER_HOST=unix://") {
		t.Fatalf("stdout = %q, want empty DOCKER_HOST when not configured", stdout.String())
	}
}
