package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/alexseymer/haetae/internal/agent"
)

const (
	envAgentDockerSocket     = "HAETAE_AGENT_DOCKER_SOCKET"
	envInventoryDockerSocket = "HAETAE_AGENT_INVENTORY_DOCKER_SOCKET"
	envDeployDockerHost      = "HAETAE_AGENT_DEPLOY_DOCKER_HOST"
	envAgentMode             = "HAETAE_AGENT_MODE"
	defaultDockerSocket      = "/var/run/docker.sock"
)

// runArgs is the resolved configuration for `haetae-agent run`.
type runArgs struct {
	StateDir              string
	DockerSocket          string
	InventoryDockerSocket string
	DeployDockerHost      string // empty = unset; else unix:///absolute/path
	// InventoryExplicit is true when the inventory socket came from the flag
	// or the environment. False means it followed the agent socket.
	InventoryExplicit bool
	// DeployExplicit is true when the deploy host came from the flag or the
	// environment. False means deploy and ingress inherit DOCKER_HOST.
	DeployExplicit bool
	ProcRoot       string
	DiskPath       string
	Interval       time.Duration
	HTTPPort       int
	HTTPSPort      int
	MaxAutonomy    string
	// Mode is the raw --mode value (flag, else env, else empty). The caller
	// validates it with agent.ParseMode; empty means deploy.
	Mode string
}

// socketPathPattern is the allowlist for a Docker socket path: absolute,
// and only letters, digits, and . _ / -. Combined with filepath.Clean so
// "..", "//" and similar cannot pass.
// \z, not $: Go's $ also matches before a trailing newline.
var socketPathPattern = regexp.MustCompile(`^/[A-Za-z0-9._/-]+\z`)

// parseRunArgs parses run flags. Flags win over the environment; the
// environment wins over defaults. A variable or flag that is set but empty
// is an error (it does not select the default). Socket paths must match
// socketPathPattern and be clean; DeployDockerHost, when set, must be
// unix:// plus such a path.
func parseRunArgs(args []string, lookup func(string) (string, bool)) (runArgs, error) {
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
	hostMode := fs.String("mode", "", "host mode: observe, restart or deploy (env "+envAgentMode+"; default deploy)")
	if err := fs.Parse(args); err != nil {
		return runArgs{}, err
	}

	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	agentEnv, agentEnvSet := lookup(envAgentDockerSocket)
	sock, _, err := resolveSocketPath("docker-socket", envAgentDockerSocket, *dockerSocket, set["docker-socket"], agentEnv, agentEnvSet, defaultDockerSocket)
	if err != nil {
		return runArgs{}, err
	}
	invEnv, invEnvSet := lookup(envInventoryDockerSocket)
	inv, invExplicit, err := resolveSocketPath("inventory-docker-socket", envInventoryDockerSocket, *inventorySocket, set["inventory-docker-socket"], invEnv, invEnvSet, sock)
	if err != nil {
		return runArgs{}, err
	}
	depEnv, depEnvSet := lookup(envDeployDockerHost)
	host, depExplicit, err := resolveDeployDockerHost(*deployHost, set["deploy-docker-host"], depEnv, depEnvSet)
	if err != nil {
		return runArgs{}, err
	}

	modeEnv, modeEnvSet := lookup(envAgentMode)
	mode, err := resolveMode(*hostMode, set["mode"], modeEnv, modeEnvSet)
	if err != nil {
		return runArgs{}, err
	}

	return runArgs{
		StateDir:              *stateDir,
		DockerSocket:          sock,
		InventoryDockerSocket: inv,
		DeployDockerHost:      host,
		InventoryExplicit:     invExplicit,
		DeployExplicit:        depExplicit,
		ProcRoot:              *procRoot,
		DiskPath:              *diskPath,
		Interval:              *interval,
		HTTPPort:              *httpPort,
		HTTPSPort:             *httpsPort,
		MaxAutonomy:           *maxAutonomy,
		Mode:                  mode,
	}, nil
}

// resolveMode applies flag over env. A flag or variable that is set but
// empty is an error, like the other settings in this file.
func resolveMode(flagVal string, flagSet bool, envVal string, envSet bool) (string, error) {
	switch {
	case flagSet:
		if flagVal == "" {
			return "", errors.New("--mode is set but empty")
		}
		return flagVal, nil
	case envSet:
		if envVal == "" {
			return "", fmt.Errorf("%s is set but empty", envAgentMode)
		}
		return envVal, nil
	}
	return "", nil
}

func resolveSocketPath(flagName, envName, flagVal string, flagSet bool, envVal string, envSet bool, defaultVal string) (string, bool, error) {
	var path string
	explicit := true
	switch {
	case flagSet:
		if flagVal == "" {
			return "", false, fmt.Errorf("%s: docker socket path is empty", flagName)
		}
		path = flagVal
	case envSet:
		if envVal == "" {
			return "", false, fmt.Errorf("%s is set but empty", envName)
		}
		path = envVal
	default:
		path = defaultVal
		explicit = false
	}
	if err := validateSocketPath(path); err != nil {
		return "", false, fmt.Errorf("%s: %w", flagName, err)
	}
	return path, explicit, nil
}

func resolveDeployDockerHost(flagVal string, flagSet bool, envVal string, envSet bool) (string, bool, error) {
	var host string
	switch {
	case flagSet:
		if flagVal == "" {
			return "", false, errors.New("--deploy-docker-host is set but empty")
		}
		host = flagVal
	case envSet:
		if envVal == "" {
			return "", false, fmt.Errorf("%s is set but empty", envDeployDockerHost)
		}
		host = envVal
	default:
		return "", false, nil
	}
	if err := validateDockerHost(host); err != nil {
		return "", false, err
	}
	return host, true, nil
}

func validateSocketPath(path string) error {
	if path == "" {
		return errors.New("docker socket path is empty")
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("docker socket path must be absolute, got %q", path)
	}
	if filepath.Clean(path) != path {
		return fmt.Errorf("docker socket path must be clean, got %q", path)
	}
	if !socketPathPattern.MatchString(path) {
		return fmt.Errorf("invalid docker socket path %q", path)
	}
	return nil
}

func validateDockerHost(host string) error {
	const prefix = "unix://"
	if !strings.HasPrefix(host, prefix) {
		return fmt.Errorf("deploy docker host must be unix:///absolute/path, got %q", host)
	}
	path := strings.TrimPrefix(host, prefix)
	if err := validateSocketPath(path); err != nil {
		return fmt.Errorf("deploy docker host must be unix:///absolute/path: %w", err)
	}
	return nil
}

// warnUnsetProxySockets logs one warning when the agent socket is a proxy
// path (anything other than the default socket) and the inventory socket
// and/or the deploy host were left unset. It does not change those defaults:
// inventory then follows the agent socket, and deploy and ingress inherit
// DOCKER_HOST. The line names the missing settings and contains no values.
func warnUnsetProxySockets(log *slog.Logger, ra runArgs) {
	if log == nil || ra.DockerSocket == defaultDockerSocket {
		return
	}
	var missing []string
	if !ra.InventoryExplicit {
		missing = append(missing, envInventoryDockerSocket)
	}
	if !ra.DeployExplicit {
		missing = append(missing, envDeployDockerHost)
	}
	if len(missing) == 0 {
		return
	}
	log.Warn("agent docker socket is not the default; unset companion settings follow that socket or inherit DOCKER_HOST",
		"missing", strings.Join(missing, ","))
}
