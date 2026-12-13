package main

import (
	"strings"
	"testing"
)

func TestParseRunArgsDefaults(t *testing.T) {
	got, err := parseRunArgs(nil, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if got.DockerSocket != defaultDockerSocket {
		t.Fatalf("docker socket = %q, want %q", got.DockerSocket, defaultDockerSocket)
	}
	if got.InventoryDockerSocket != defaultDockerSocket {
		t.Fatalf("inventory socket = %q, want agent default %q", got.InventoryDockerSocket, defaultDockerSocket)
	}
	if got.DeployDockerHost != "" {
		t.Fatalf("deploy host = %q, want unset", got.DeployDockerHost)
	}
}

func TestParseRunArgsDockerSocketFlagWinsOverEnv(t *testing.T) {
	env := map[string]string{envAgentDockerSocket: "/run/from-env.sock"}
	got, err := parseRunArgs([]string{"--docker-socket", "/run/from-flag.sock"}, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if got.DockerSocket != "/run/from-flag.sock" {
		t.Fatalf("got %q", got.DockerSocket)
	}
	if got.InventoryDockerSocket != "/run/from-flag.sock" {
		t.Fatalf("inventory should default to agent socket, got %q", got.InventoryDockerSocket)
	}
}

func TestParseRunArgsDockerSocketFromEnv(t *testing.T) {
	env := map[string]string{envAgentDockerSocket: "/run/haetae/agent.sock"}
	got, err := parseRunArgs(nil, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if got.DockerSocket != "/run/haetae/agent.sock" {
		t.Fatalf("got %q", got.DockerSocket)
	}
}

func TestParseRunArgsInventorySocketFlagAndEnv(t *testing.T) {
	env := map[string]string{
		envAgentDockerSocket:     "/run/haetae/agent.sock",
		envInventoryDockerSocket: "/run/from-env-inv.sock",
	}
	got, err := parseRunArgs([]string{"--inventory-docker-socket", "/run/from-flag-inv.sock"}, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if got.InventoryDockerSocket != "/run/from-flag-inv.sock" {
		t.Fatalf("got %q", got.InventoryDockerSocket)
	}

	got, err = parseRunArgs(nil, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if got.InventoryDockerSocket != "/run/from-env-inv.sock" {
		t.Fatalf("env inventory = %q", got.InventoryDockerSocket)
	}
}

func TestParseRunArgsDeployDockerHostFlagWinsOverEnv(t *testing.T) {
	env := map[string]string{envDeployDockerHost: "unix:///run/from-env.sock"}
	got, err := parseRunArgs([]string{"--deploy-docker-host", "unix:///run/from-flag.sock"}, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if got.DeployDockerHost != "unix:///run/from-flag.sock" {
		t.Fatalf("got %q", got.DeployDockerHost)
	}
}

func TestParseRunArgsDeployDockerHostFromEnv(t *testing.T) {
	env := map[string]string{envDeployDockerHost: "unix:///run/haetae/deploy.sock"}
	got, err := parseRunArgs(nil, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if got.DeployDockerHost != "unix:///run/haetae/deploy.sock" {
		t.Fatalf("got %q", got.DeployDockerHost)
	}
}

func TestParseRunArgsRejectsRelativeSocket(t *testing.T) {
	_, err := parseRunArgs([]string{"--docker-socket", "relative.sock"}, func(string) string { return "" })
	if err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseRunArgsRejectsUncleanSocket(t *testing.T) {
	_, err := parseRunArgs([]string{"--docker-socket", "/run/../etc/docker.sock"}, func(string) string { return "" })
	if err == nil || !strings.Contains(err.Error(), "clean") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseRunArgsRejectsInvalidDeployHost(t *testing.T) {
	cases := []string{
		"tcp://127.0.0.1:2375",
		"unix://relative.sock",
		"/run/haetae/deploy.sock",
		"unix:///run/../etc/docker.sock",
	}
	for _, host := range cases {
		_, err := parseRunArgs([]string{"--deploy-docker-host", host}, func(string) string { return "" })
		if err == nil {
			t.Fatalf("expected error for %q", host)
		}
	}
}

func TestParseRunArgsRejectsBadEnvSocket(t *testing.T) {
	env := map[string]string{envAgentDockerSocket: "not-absolute"}
	_, err := parseRunArgs(nil, func(k string) string { return env[k] })
	if err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("err = %v", err)
	}
}

func TestValidateDockerHostOK(t *testing.T) {
	if err := validateDockerHost("unix:///run/haetae/deploy.sock"); err != nil {
		t.Fatal(err)
	}
}
