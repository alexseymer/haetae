// Command haetae-dockerproxy is the allowlisting Docker socket proxy (ADR 0003).
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/alexseymer/haetae/internal/dockerproxy"
	"github.com/alexseymer/haetae/internal/version"
)

const usage = `usage:
  haetae-dockerproxy [--upstream PATH] [--runtime-dir DIR] [--group NAME]
  haetae-dockerproxy --check [--runtime-dir DIR]
  haetae-dockerproxy --version

Environment (text equivalents of the flags):
  HAETAE_DOCKERPROXY_UPSTREAM
  HAETAE_DOCKERPROXY_RUNTIME_DIR
  HAETAE_DOCKERPROXY_GROUP
`

func main() {
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	showVersion := flag.Bool("version", false, "print version and exit")
	check := flag.Bool("check", false, "dial each profile socket, GET /version, exit 0/1")
	upstream := flag.String("upstream", envOr("HAETAE_DOCKERPROXY_UPSTREAM", "/var/run/docker.sock"),
		"upstream Docker Engine unix socket")
	runtimeDir := flag.String("runtime-dir", envOr("HAETAE_DOCKERPROXY_RUNTIME_DIR", "/run/haetae"),
		"directory for agent.sock, observe.sock, inventory.sock, deploy.sock")
	group := flag.String("group", envOr("HAETAE_DOCKERPROXY_GROUP", "haetae-agent"),
		"group owner for the runtime dir and sockets")
	flag.Parse()

	if *showVersion {
		fmt.Println(version.String("haetae-dockerproxy"))
		return
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	if *check {
		if err := dockerproxy.DialCheck(*runtimeDir); err != nil {
			log.Error("check failed", "err", err)
			os.Exit(1)
		}
		return
	}

	srv, err := dockerproxy.New(dockerproxy.Config{
		Upstream:   *upstream,
		RuntimeDir: *runtimeDir,
		Group:      *group,
	})
	if err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
	if err := srv.Start(); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
	log.Info("listening",
		"upstream", *upstream,
		"runtime_dir", *runtimeDir,
		"group", *group,
	)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	log.Info("shutting down")
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		log.Error("shutdown", "err", err)
		_ = srv.Close()
		os.Exit(1)
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
