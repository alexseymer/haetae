package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func lookupUnset(string) (string, bool) { return "", false }

func lookupEnv(env map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}
}

func TestParseRunArgsDefaults(t *testing.T) {
	got, err := parseRunArgs(nil, lookupUnset)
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
	got, err := parseRunArgs([]string{"--docker-socket", "/run/from-flag.sock"}, lookupEnv(env))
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
	got, err := parseRunArgs(nil, lookupEnv(env))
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
	got, err := parseRunArgs([]string{"--inventory-docker-socket", "/run/from-flag-inv.sock"}, lookupEnv(env))
	if err != nil {
		t.Fatal(err)
	}
	if got.InventoryDockerSocket != "/run/from-flag-inv.sock" {
		t.Fatalf("got %q", got.InventoryDockerSocket)
	}

	got, err = parseRunArgs(nil, lookupEnv(env))
	if err != nil {
		t.Fatal(err)
	}
	if got.InventoryDockerSocket != "/run/from-env-inv.sock" {
		t.Fatalf("env inventory = %q", got.InventoryDockerSocket)
	}
}

func TestParseRunArgsDeployDockerHostFlagWinsOverEnv(t *testing.T) {
	env := map[string]string{envDeployDockerHost: "unix:///run/from-env.sock"}
	got, err := parseRunArgs([]string{"--deploy-docker-host", "unix:///run/from-flag.sock"}, lookupEnv(env))
	if err != nil {
		t.Fatal(err)
	}
	if got.DeployDockerHost != "unix:///run/from-flag.sock" {
		t.Fatalf("got %q", got.DeployDockerHost)
	}
}

func TestParseRunArgsDeployDockerHostFromEnv(t *testing.T) {
	env := map[string]string{envDeployDockerHost: "unix:///run/haetae/deploy.sock"}
	got, err := parseRunArgs(nil, lookupEnv(env))
	if err != nil {
		t.Fatal(err)
	}
	if got.DeployDockerHost != "unix:///run/haetae/deploy.sock" {
		t.Fatalf("got %q", got.DeployDockerHost)
	}
}

func TestParseRunArgsRejectsRelativeSocket(t *testing.T) {
	_, err := parseRunArgs([]string{"--docker-socket", "relative.sock"}, lookupUnset)
	if err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseRunArgsRejectsUncleanSocket(t *testing.T) {
	_, err := parseRunArgs([]string{"--docker-socket", "/run/../etc/docker.sock"}, lookupUnset)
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
		_, err := parseRunArgs([]string{"--deploy-docker-host", host}, lookupUnset)
		if err == nil {
			t.Fatalf("expected error for %q", host)
		}
	}
}

func TestParseRunArgsRejectsBadEnvSocket(t *testing.T) {
	env := map[string]string{envAgentDockerSocket: "not-absolute"}
	_, err := parseRunArgs(nil, lookupEnv(env))
	if err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("err = %v", err)
	}
}

func TestValidateDockerHostOK(t *testing.T) {
	if err := validateDockerHost("unix:///run/haetae/deploy.sock"); err != nil {
		t.Fatal(err)
	}
	got, err := parseRunArgs([]string{"--docker-socket", "/run/haetae/agent.sock"}, lookupUnset)
	if err != nil {
		t.Fatal(err)
	}
	if got.DockerSocket != "/run/haetae/agent.sock" {
		t.Fatalf("got %q", got.DockerSocket)
	}
}

func TestParseRunArgsEmptyEnvIsError(t *testing.T) {
	for _, key := range []string{envAgentDockerSocket, envInventoryDockerSocket, envDeployDockerHost} {
		_, err := parseRunArgs(nil, lookupEnv(map[string]string{key: ""}))
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Fatalf("%s: err = %v, want the variable name", key, err)
		}
	}
}

func TestParseRunArgsUnsetEnvKeepsDefaults(t *testing.T) {
	got, err := parseRunArgs(nil, lookupUnset)
	if err != nil {
		t.Fatal(err)
	}
	if got.DockerSocket != defaultDockerSocket || got.InventoryDockerSocket != defaultDockerSocket || got.DeployDockerHost != "" {
		t.Fatalf("got %+v", got)
	}
	if got.InventoryExplicit || got.DeployExplicit {
		t.Fatalf("unset companions must not be explicit: %+v", got)
	}
}

func TestParseRunArgsEmptyDeployFlagIsError(t *testing.T) {
	_, err := parseRunArgs([]string{"--deploy-docker-host", ""}, lookupUnset)
	if err == nil || !strings.Contains(err.Error(), "deploy-docker-host") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseRunArgsSocketAllowlist(t *testing.T) {
	bad := []string{
		"/run/a?.sock",
		"/run/a#.sock",
		"/run/a%.sock",
		`/run/a".sock`,
		`/run/a'.sock`,
		`/run/a\b.sock`,
		"/run/a\x00.sock",
		"/run/a\n.sock",
		"/run/a b.sock",
		"relative.sock",
		"unix:///run/haetae/agent.sock",
		"/run/../etc/docker.sock",
		"..",
		"//run/haetae/agent.sock",
		"/run/haetae/agent.sock\n",
	}
	for _, path := range bad {
		_, err := parseRunArgs([]string{"--docker-socket", path}, lookupUnset)
		if err == nil {
			t.Errorf("docker-socket %q accepted", path)
		}
		_, err = parseRunArgs([]string{"--inventory-docker-socket", path}, lookupUnset)
		if err == nil {
			t.Errorf("inventory-docker-socket %q accepted", path)
		}
	}
	for _, host := range []string{
		"unix:///run/a?.sock",
		"unix:///run/a#.sock",
		"unix:///run/a%.sock",
		`unix:///run/a".sock`,
		`unix:///run/a'.sock`,
		`unix:///run/a\b.sock`,
		"unix:///run/a\x00.sock",
		"unix:///run/a\n.sock",
		"unix:///run/a b.sock",
		"unix://relative.sock",
		"unix:///run/../etc/docker.sock",
		"unix:////run/haetae/deploy.sock",
		"unix:///run/haetae/agent.sock\n",
	} {
		_, err := parseRunArgs([]string{"--deploy-docker-host", host}, lookupUnset)
		if err == nil {
			t.Errorf("deploy-docker-host %q accepted", host)
		}
	}
	_, err := parseRunArgs(nil, lookupEnv(map[string]string{envAgentDockerSocket: "/run/a?.sock"}))
	if err == nil {
		t.Fatal("env socket with ? accepted")
	}
}

func TestWarnUnsetProxySockets(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))

	proxy, err := parseRunArgs(nil, lookupEnv(map[string]string{envAgentDockerSocket: "/run/haetae/agent.sock"}))
	if err != nil {
		t.Fatal(err)
	}
	warnUnsetProxySockets(log, proxy)
	got := buf.String()
	if strings.Count(got, "\n") != 1 {
		t.Fatalf("want one warning line, got %q", got)
	}
	if !strings.Contains(got, envInventoryDockerSocket) || !strings.Contains(got, envDeployDockerHost) {
		t.Fatalf("warning must name both missing settings, got %q", got)
	}
	if strings.Contains(got, "/run/haetae/agent.sock") {
		t.Fatalf("warning must not include the socket path, got %q", got)
	}

	buf.Reset()
	warnUnsetProxySockets(log, runArgs{DockerSocket: defaultDockerSocket})
	if buf.Len() != 0 {
		t.Fatalf("default socket must not warn, got %q", buf.String())
	}

	buf.Reset()
	both, err := parseRunArgs([]string{
		"--docker-socket", "/run/haetae/agent.sock",
		"--inventory-docker-socket", "/run/haetae/inventory.sock",
		"--deploy-docker-host", "unix:///run/haetae/deploy.sock",
	}, lookupUnset)
	if err != nil {
		t.Fatal(err)
	}
	warnUnsetProxySockets(log, both)
	if buf.Len() != 0 {
		t.Fatalf("explicit companions must not warn, got %q", buf.String())
	}

	buf.Reset()
	deployMissing, err := parseRunArgs([]string{
		"--docker-socket", "/run/haetae/agent.sock",
		"--inventory-docker-socket", "/run/haetae/inventory.sock",
	}, lookupUnset)
	if err != nil {
		t.Fatal(err)
	}
	warnUnsetProxySockets(log, deployMissing)
	got = buf.String()
	if strings.Count(got, "\n") != 1 || !strings.Contains(got, envDeployDockerHost) || strings.Contains(got, envInventoryDockerSocket) {
		t.Fatalf("want only the deploy setting named, got %q", got)
	}
}

func TestParseRunArgsModeDefaultsEmpty(t *testing.T) {
	got, err := parseRunArgs(nil, lookupUnset)
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode != "" {
		t.Fatalf("mode = %q, want empty (deploy by default)", got.Mode)
	}
}

func TestParseRunArgsModeFlagWinsOverEnv(t *testing.T) {
	env := map[string]string{envAgentMode: "deploy"}
	got, err := parseRunArgs([]string{"--mode", "observe"}, lookupEnv(env))
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode != "observe" {
		t.Fatalf("mode = %q, want observe", got.Mode)
	}
}

func TestParseRunArgsModeFromEnv(t *testing.T) {
	env := map[string]string{envAgentMode: "restart"}
	got, err := parseRunArgs(nil, lookupEnv(env))
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode != "restart" {
		t.Fatalf("mode = %q, want restart", got.Mode)
	}
}

func TestParseRunArgsModeEmptyIsError(t *testing.T) {
	if _, err := parseRunArgs([]string{"--mode", ""}, lookupUnset); err == nil {
		t.Fatal("empty --mode: want error")
	}
	env := map[string]string{envAgentMode: ""}
	if _, err := parseRunArgs(nil, lookupEnv(env)); err == nil {
		t.Fatal("empty HAETAE_AGENT_MODE: want error")
	}
}
