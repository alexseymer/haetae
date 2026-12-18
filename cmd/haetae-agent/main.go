// Command haetae-agent is the Haetae host agent.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/alexseymer/haetae/internal/agent"
	"github.com/alexseymer/haetae/internal/agent/deploy"
	"github.com/alexseymer/haetae/internal/agent/ingress"
	"github.com/alexseymer/haetae/internal/agent/scan"
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
	"github.com/alexseymer/haetae/internal/redact"
	"github.com/alexseymer/haetae/internal/version"
)

const usage = `usage:
  haetae-agent enroll --server URL --ca-pin PIN [--token TOKEN] [--state-dir DIR]
  haetae-agent run [flags]
  haetae-agent doctor [--json] [--docker-socket PATH] [--proc-root PATH] [--disk-path PATH]
  haetae-agent --version

enroll: --token wins over the HAETAE_ENROLL_TOKEN environment variable when both are set.

run Docker sockets (flag wins over env over default):
  --docker-socket / HAETAE_AGENT_DOCKER_SOCKET
      agent Engine API client (default /var/run/docker.sock)
  --inventory-docker-socket / HAETAE_AGENT_INVENTORY_DOCKER_SOCKET
      passed to haetae-inventory (default: agent's socket)
  --deploy-docker-host / HAETAE_AGENT_DEPLOY_DOCKER_HOST
      DOCKER_HOST for deploy/ingress CLI (unix:///absolute/path; default: unset)
run host mode (flag wins over env; default deploy):
  --mode observe|restart|deploy / HAETAE_AGENT_MODE
      local ceiling set on the host; observe refuses every change, restart refuses deploys
`

const defaultStateDir = "/var/lib/haetae-agent"

// defaultMemoryLimit is the Go heap target, below the 50 MB RSS budget
// (spec S10) so the GC works harder before the agent gets close to it.
// GOMEMLIMIT in the environment overrides it.
const defaultMemoryLimit = 40 << 20

func main() {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(defaultMemoryLimit)
	}
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.String("haetae-agent"))
		return
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	args := flag.Args()
	if len(args) == 0 {
		flag.Usage()
		os.Exit(2)
	}
	var err error
	switch args[0] {
	case "enroll":
		err = enroll(ctx, args[1:])
	case "run":
		err = run(ctx, args[1:], log)
	case "doctor":
		os.Exit(doctor(args[1:], os.Stdout, os.Stderr))
	default:
		flag.Usage()
		os.Exit(2)
	}
	if err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

type enrollArgs struct {
	ServerURL string
	Token     string
	CAPin     string
	StateDir  string
}

// parseEnrollArgs parses enroll flags. The --token flag wins over HAETAE_ENROLL_TOKEN.
func parseEnrollArgs(args []string, getenv func(string) string) (enrollArgs, error) {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	serverURL := fs.String("server", "", "gateway URL, e.g. https://haetae.example.com:8443")
	token := fs.String("token", "", "single-use enrollment token (or HAETAE_ENROLL_TOKEN)")
	caPin := fs.String("ca-pin", "", "CA fingerprint printed with the token (sha256:...)")
	stateDir := fs.String("state-dir", defaultStateDir, "where the agent keeps its identity")
	if err := fs.Parse(args); err != nil {
		return enrollArgs{}, err
	}
	tok := *token
	if tok == "" {
		tok = getenv("HAETAE_ENROLL_TOKEN")
	}
	if *serverURL == "" || tok == "" || *caPin == "" {
		return enrollArgs{}, errors.New("--server, --token (or HAETAE_ENROLL_TOKEN) and --ca-pin are required")
	}
	return enrollArgs{
		ServerURL: *serverURL,
		Token:     tok,
		CAPin:     *caPin,
		StateDir:  *stateDir,
	}, nil
}

func enroll(ctx context.Context, args []string) error {
	ea, err := parseEnrollArgs(args, os.Getenv)
	if err != nil {
		return err
	}

	id, err := agent.Enroll(ctx, ea.ServerURL, ea.Token, ea.CAPin, ea.StateDir)
	if err != nil {
		return err
	}
	fmt.Printf("Enrolled as host %s. Start the agent with: haetae-agent run --state-dir %s\n", id.HostID, ea.StateDir)
	return nil
}

func run(ctx context.Context, args []string, log *slog.Logger) error {
	if err := dropAmbientCaps(); err != nil {
		return fmt.Errorf("drop ambient capabilities: %w", err)
	}
	ra, err := parseRunArgs(args, os.LookupEnv)
	if err != nil {
		return err
	}
	autonomyCap, err := agent.ParseMaxAutonomy(ra.MaxAutonomy)
	if err != nil {
		return err
	}
	hostMode, err := agent.ParseMode(ra.Mode)
	if err != nil {
		return err
	}
	policy := agent.NewPolicy(autonomyCap, log.With("component", "policy"))
	policy.SetMode(hostMode)
	log.Info("host mode", "mode", hostMode)
	id, err := agent.LoadIdentity(ra.StateDir)
	if err != nil {
		return err
	}
	log = log.With("host_id", id.HostID)
	log.Info("agent starting", "server", id.ServerURL, "version", version.Version)
	deployHostLog := ra.DeployDockerHost
	if deployHostLog == "" {
		deployHostLog = "(unset)"
	}
	log.Info("docker sockets",
		"agent", ra.DockerSocket,
		"inventory", ra.InventoryDockerSocket,
		"deploy_docker_host", deployHostLog,
	)
	warnUnsetProxySockets(log, ra)

	allowLocalGit := os.Getenv("HAETAE_AGENT_ALLOW_LOCAL_GIT") == "1"
	tlsInternal := os.Getenv("HAETAE_AGENT_CADDY_TLS") == "internal"
	caddyName := os.Getenv("HAETAE_AGENT_CADDY_NAME")
	caddyVol := os.Getenv("HAETAE_AGENT_CADDY_VOLUME_PREFIX")
	healthWindow := parseEnvDuration("HAETAE_AGENT_HEALTH_WINDOW")
	watchInterval := parseEnvDuration("HAETAE_AGENT_WATCH_INTERVAL")
	startTimeout := parseEnvDuration("HAETAE_AGENT_START_TIMEOUT")

	// 30 batches at the default interval keep five minutes of metrics while
	// the control plane is unreachable.
	out := agent.NewOutbox(30)
	mon := agent.NewMonitor(agent.MonitorConfig{
		DockerSocket: ra.DockerSocket,
		ProcRoot:     ra.ProcRoot,
		DiskPath:     ra.DiskPath,
		Interval:     ra.Interval,
	}, out, log.With("component", "monitor"))
	logs := agent.NewLogManager(agent.LogConfig{}, mon.Docker(), out, log.With("component", "logs"))
	// On-disk scratch. A RAM-backed /tmp counts against the helper cgroup limit.
	scanCfg := scan.Config{
		DockerSocket: ra.InventoryDockerSocket,
		TempDir:      filepath.Join(ra.StateDir, "scan-tmp"),
	}
	// HAETAE_SCAN_DAILY_EVERY is test-only; ignored unless HAETAE_TEST_HOOKS=1.
	if os.Getenv("HAETAE_TEST_HOOKS") == "1" {
		if d := parseEnvDuration("HAETAE_SCAN_DAILY_EVERY"); d > 0 {
			scanCfg.DailyEvery = d
			scanCfg.RandJitter = func(time.Duration) time.Duration { return 0 }
		}
	}
	scanner := scan.NewScanner(scanCfg, mon.Docker(), nil, out, log.With("component", "scan"))
	caddyContainer := caddyName
	if caddyContainer == "" {
		caddyContainer = ingress.DefaultContainerName
	}
	sec := startSecurity(ctx, mon.Docker(), out, ra.StateDir, caddyContainer, ra.HTTPPort, ra.HTTPSPort, log)
	mon.OnRunning = func(running map[string]string) {
		logs.Sync(ctx, running)
		scanner.OnRunning(running)
		sec.TriggerScan()
	}

	runner := deploy.ExecRunner{StateDir: ra.StateDir, DockerHost: ra.DeployDockerHost}
	ing, err := newIngress(ingressConfig{
		StateDir:      ra.StateDir,
		HTTPPort:      ra.HTTPPort,
		HTTPSPort:     ra.HTTPSPort,
		Runner:        runner,
		TLSInternal:   tlsInternal,
		ContainerName: caddyName,
		VolumePrefix:  caddyVol,
	})
	if err != nil {
		return err
	}
	redactor := redact.New()
	emit := &deployEmitHook{inner: out, onHealthy: scanner.OnDeployHealthy}
	hostname, _ := os.Hostname()
	deploys := deploy.New(deploy.Config{
		StateDir:         ra.StateDir,
		AllowLocalGit:    allowLocalGit,
		Runner:           runner,
		Ingress:          ing,
		Emit:             emit,
		HealthWindow:     healthWindow,
		StartTimeout:     startTimeout,
		Inspect:          mon.Docker(),
		UpdateEmit:       out.UpdateEvent,
		IngressContainer: caddyContainer,
		AgentHostname:    hostname,
		Redact: func(ctx context.Context, lines []string) ([]string, error) {
			res, err := redactor.RedactBatch(ctx, lines, 500*time.Millisecond)
			if err != nil {
				return nil, err
			}
			return res.Lines, nil
		},
	})
	defer deploys.Close()

	watcher := &deploy.Watcher{
		Runner:        runner,
		AllowLocalGit: allowLocalGit,
		Interval:      watchInterval,
		Log:           log.With("component", "watch"),
	}
	go watcher.Run(ctx, out.PutBranchUpdate)

	go mon.Run(ctx)
	go logs.Run(ctx)
	go scanner.Run(ctx)

	guard := restartGuard{docker: mon.Docker(), caddyName: caddyContainer, hostname: hostname, projects: deploys}
	handler := commandHandler{logs: logs, scan: scanner, sec: sec}
	return agent.Run(ctx, id, log, agent.RunOptions{
		Outbox:        out,
		OnConnected:   mon.Resync,
		DockerVersion: mon.DockerVersion,
		OnGreen:       logs.SetGreen,
		Handler:       handler.Handle,
		Deploys:       deploys,
		Updates:       updateAdapter{deploys},
		Watcher:       watcher,
		StateDir:      ra.StateDir,

		Policy:           policy,
		RestartContainer: guard.restart,
	})
}

// updateAdapter is the agent's UpdateHandler. The apply logic lives on the
// deploy manager so it shares the per-project operation lock.
type updateAdapter struct{ m *deploy.Manager }

func (a updateAdapter) Handle(ctx context.Context, cmd *agentv1.Command) *agentv1.CommandResult {
	return a.m.HandleUpdate(ctx, cmd)
}

// parseEnvDuration returns the duration in env key, or 0 if unset/invalid
// (callers treat 0 as "use the package default").
func parseEnvDuration(key string) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return 0
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0
	}
	return d
}
