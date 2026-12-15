package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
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

// The socket is missing at start. A fake Engine API appears 300 ms later and
// the same monitor loop reports DockerReachable without the process exiting.
func TestMonitorSocketAppearsWithoutRestart(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "late.sock")
	out := NewOutbox(4)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mon := NewMonitor(MonitorConfig{
		DockerSocket:  sock,
		ProcRoot:      t.TempDir(),
		DiskPath:      t.TempDir(),
		Interval:      time.Hour,
		SnapshotEvery: time.Hour,
	}, out, log)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	started := time.Now()
	go func() {
		defer close(done)
		mon.Run(ctx)
	}()

	req, err := out.Next(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if req.GetState() == nil || req.GetState().DockerReachable {
		t.Fatalf("first snapshot = %+v, want unreachable", req.GetState())
	}

	if wait := 300*time.Millisecond - time.Since(started); wait > 0 {
		time.Sleep(wait)
	}
	serveFakeDocker(t, sock)

	deadline := time.Now().Add(8 * time.Second)
	var reachable bool
	for time.Now().Before(deadline) {
		nctx, ncancel := context.WithDeadline(ctx, deadline)
		req, err = out.Next(nctx)
		ncancel()
		if err != nil {
			t.Fatal(err)
		}
		snap := req.GetState()
		if snap != nil && snap.DockerReachable {
			reachable = true
			if snap.DockerVersion != "24.0.0" {
				t.Fatalf("version = %q", snap.DockerVersion)
			}
			break
		}
	}
	if !reachable {
		t.Fatal("no snapshot with DockerReachable=true after the socket appeared")
	}
	select {
	case <-done:
		t.Fatal("monitor exited when the socket appeared; it must keep running")
	default:
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("monitor did not stop after cancel")
	}
}

func serveFakeDocker(t *testing.T, sock string) {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	versionPath := "/" + dockerapi.APIVersion + "/version"
	listPath := "/" + dockerapi.APIVersion + "/containers/json"
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case versionPath:
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"Version":"24.0.0","ApiVersion":"1.41"}`)
			case listPath:
				_, _ = io.WriteString(w, `[]`)
			default:
				<-r.Context().Done()
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
}
