package main

import (
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/alexseymer/haetae/internal/agent"
)

const (
	envAgentDockerSocket     = "HAETAE_AGENT_DOCKER_SOCKET"
	envInventoryDockerSocket = "HAETAE_AGENT_INVENTORY_DOCKER_SOCKET"
	envDeployDockerHost      = "HAETAE_AGENT_DEPLOY_DOCKER_HOST"
	defaultDockerSocket      = "/var/run/docker.sock"
)

// runArgs is the resolved configuration for `haetae-agent run`.
type runArgs struct {
	StateDir              string
	DockerSocket          string
	InventoryDockerSocket string
	DeployDockerHost      string // empty = unset; else unix:///absolute/path
	ProcRoot              string
	DiskPath              string
	Interval              time.Duration
	HTTPPort              int
	HTTPSPort             int
	MaxAutonomy           string
}

// parseRunArgs parses run flags. Flags win over the environment; the
// environment wins over defaults. Socket paths must be absolute and clean;
// DeployDockerHost, when set, must be unix:///absolute/path.
func parseRunArgs(args []string, getenv func(string) string) (runArgs, error) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	stateDir := fs.String("state-dir", defaultStateDir, "where the agent keeps its identity")
	dockerSocket := fs.String("docker-socket", "", "Docker Engine API socket for the agent client (env "+envAgentDockerSocket+"; default "+defaultDockerSocket+")")
	inventorySocket := fs.String("inventory-docker-socket", "", "socket passed to haetae-inventory as --docker-socket (env "+envInventoryDockerSocket+"; default: agent's socket)")
	deployHost := fs.String("deploy-docker-host", "", "DOCKER_HOST for docker/docker compose used by deploy and ingress (env "+envDeployDockerHost+"; default: unset)")
	procRoot := fs.String("proc-root", "/proc", "proc filesystem to read host metrics from")
	diskPath := fs.String("disk-path", "/", "filesystem whose usage is reported")
	interval := fs.Duration("interval", 10*time.Second, "metrics sampling interval")
	httpPort := fs.Int("ingress-http-port", 80, "host port published for HTTP ingress")
	httpsPort := fs.Int("ingress-https-port", 443, "host port published for HTTPS ingress")
	maxAutonomy := fs.String("max-autonomy", agent.LevelAct, "highest operator autonomy this agent accepts: report, suggest or act")
	if err := fs.Parse(args); err != nil {
		return runArgs{}, err
	}

	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	sock, err := resolveSocketPath("docker-socket", *dockerSocket, set["docker-socket"], getenv(envAgentDockerSocket), defaultDockerSocket)
	if err != nil {
		return runArgs{}, err
	}
	invDefault := sock
	inv, err := resolveSocketPath("inventory-docker-socket", *inventorySocket, set["inventory-docker-socket"], getenv(envInventoryDockerSocket), invDefault)
	if err != nil {
		return runArgs{}, err
	}
	host, err := resolveDeployDockerHost(*deployHost, set["deploy-docker-host"], getenv(envDeployDockerHost))
	if err != nil {
		return runArgs{}, err
	}

	return runArgs{
		StateDir:              *stateDir,
		DockerSocket:          sock,
		InventoryDockerSocket: inv,
		DeployDockerHost:      host,
		ProcRoot:              *procRoot,
		DiskPath:              *diskPath,
		Interval:              *interval,
		HTTPPort:              *httpPort,
		HTTPSPort:             *httpsPort,
		MaxAutonomy:           *maxAutonomy,
	}, nil
}

func resolveSocketPath(flagName, flagVal string, flagSet bool, envVal, defaultVal string) (string, error) {
	var path string
	switch {
	case flagSet:
		path = flagVal
	case envVal != "":
		path = envVal
	default:
		path = defaultVal
	}
	if err := validateSocketPath(path); err != nil {
		return "", fmt.Errorf("%s: %w", flagName, err)
	}
	return path, nil
}

func resolveDeployDockerHost(flagVal string, flagSet bool, envVal string) (string, error) {
	var host string
	switch {
	case flagSet:
		host = flagVal
	case envVal != "":
		host = envVal
	default:
		return "", nil
	}
	if host == "" {
		return "", nil
	}
	if err := validateDockerHost(host); err != nil {
		return "", err
	}
	return host, nil
}

func validateSocketPath(path string) error {
	if path == "" {
		return errors.New("docker socket path is empty")
	}
	if strings.ContainsAny(path, " \t\n\r;&|$`") {
		return fmt.Errorf("invalid docker socket path %q", path)
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("docker socket path must be absolute, got %q", path)
	}
	if filepath.Clean(path) != path {
		return fmt.Errorf("docker socket path must be clean, got %q", path)
	}
	return nil
}

func validateDockerHost(host string) error {
	const prefix = "unix://"
	if !strings.HasPrefix(host, prefix) {
		return fmt.Errorf("deploy docker host must be unix:///absolute/path, got %q", host)
	}
	path := strings.TrimPrefix(host, prefix)
	if path == "" || !filepath.IsAbs(path) {
		return fmt.Errorf("deploy docker host must be unix:///absolute/path, got %q", host)
	}
	if filepath.Clean(path) != path {
		return fmt.Errorf("deploy docker host path must be clean, got %q", host)
	}
	if strings.ContainsAny(path, " \t\n\r;&|$`") {
		return fmt.Errorf("invalid deploy docker host %q", host)
	}
	return nil
}
