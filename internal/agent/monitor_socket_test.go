package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alexseymer/haetae/internal/agent/dockerapi"
)

// Missing configured socket: typed error, no fallback to /var/run/docker.sock,
// and the monitor keeps running (does not exit) with its existing backoff.
func TestMonitorMissingSocketNoFallback(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "proxy-down.sock")
	out := NewOutbox(4)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mon := NewMonitor(MonitorConfig{
		DockerSocket:  sock,
		ProcRoot:      t.TempDir(),
		DiskPath:      t.TempDir(),
		Interval:      time.Hour,
		SnapshotEvery: time.Hour,
	}, out, log)

	if mon.Docker().SocketPath() != sock {
		t.Fatalf("client socket = %q, want %q (no fallback)", mon.Docker().SocketPath(), sock)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		mon.Run(ctx)
	}()

	// First snapshot should record the dial failure.
	req, err := out.Next(ctx)
	if err != nil {
		cancel()
		<-done
		t.Fatalf("Next: %v", err)
	}
	snap := req.GetState()
	if snap == nil {
		cancel()
		<-done
		t.Fatal("expected state snapshot")
	}
	if snap.DockerReachable {
		cancel()
		<-done
		t.Fatal("docker must be unreachable")
	}
	if !strings.Contains(snap.DockerError, sock) {
		cancel()
		<-done
		t.Fatalf("DockerError = %q, want configured path %q", snap.DockerError, sock)
	}
	if strings.Contains(snap.DockerError, "/var/run/docker.sock") {
		cancel()
		<-done
		t.Fatalf("must not fall back: %q", snap.DockerError)
	}
	_, verr := mon.Docker().Version(context.Background())
	if !errors.Is(verr, dockerapi.ErrSocketUnavailable) {
		cancel()
		<-done
		t.Fatalf("Version err = %v, want ErrSocketUnavailable", verr)
	}

	// Still running: cancel and wait for a clean stop (must not have exited early).
	time.Sleep(50 * time.Millisecond)
	select {
	case <-done:
		t.Fatal("monitor exited while socket was unavailable; must keep retrying")
	default:
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("monitor did not stop after cancel")
	}
}
