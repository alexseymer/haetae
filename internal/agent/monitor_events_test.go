package agent

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/alexseymer/haetae/internal/agent/dockerapi"
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
)

// scriptedEngine is a fake Docker Engine API on a unix socket. It counts
// container list calls and event stream connections, and lets each test
// decide what an event stream sends and when it ends.
type scriptedEngine struct {
	mu    sync.Mutex
	lists int
	conns int
	// listStateAfterFirst makes container "c1" report "created" in the first
	// list response and "running" in every later one. Otherwise it is
	// "running" from the start.
	listStateAfterFirst bool
	// onEvents runs in the handler of the n-th event stream (n starts at 1).
	// send writes one container event with the given action; done ends when
	// the client goes away.
	onEvents func(n int, send func(action string), done <-chan struct{})
}

func (e *scriptedEngine) listCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lists
}

func (e *scriptedEngine) connCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.conns
}

func serveScriptedEngine(t *testing.T, sock string, eng *scriptedEngine) {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	versionPath := "/" + dockerapi.APIVersion + "/version"
	listPath := "/" + dockerapi.APIVersion + "/containers/json"
	eventsPath := "/" + dockerapi.APIVersion + "/events"
	inspectPath := "/" + dockerapi.APIVersion + "/containers/c1/json"
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case versionPath:
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"Version":"24.0.0","ApiVersion":"1.41"}`)
			case listPath:
				eng.mu.Lock()
				eng.lists++
				state := "running"
				if eng.lists == 1 && eng.listStateAfterFirst {
					state = "created"
				}
				eng.mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `[{"Id":"c1","Names":["/web"],"Image":"nginx","State":%q,"Status":"Up","Labels":{}}]`, state)
			case inspectPath:
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"Id":"c1","RestartCount":0,"State":{"Status":"running","Running":true}}`)
			case eventsPath:
				eng.mu.Lock()
				eng.conns++
				n := eng.conns
				eng.mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				flusher, _ := w.(http.Flusher)
				flusher.Flush()
				send := func(action string) {
					_, _ = fmt.Fprintf(w, `{"Type":"container","Action":%q,"Actor":{"ID":"c1"}}`+"\n", action)
					flusher.Flush()
				}
				eng.onEvents(n, send, r.Context().Done())
			default:
				<-r.Context().Done()
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
}

// startScriptedMonitor runs a monitor against sock with the snapshot timers
// and metrics sampling turned off, so only events and the initial snapshot
// reach Docker. It stops the monitor at cleanup.
func startScriptedMonitor(t *testing.T, sock string) *Outbox {
	t.Helper()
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
	done := make(chan struct{})
	go func() {
		defer close(done)
		mon.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("monitor did not stop after cancel")
		}
	})
	return out
}

// waitFor polls cond every 5 ms until it holds or the timeout passes.
func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// nextSnapshotWhere reads pushed messages until a state snapshot satisfies
// want, or fails the test after two seconds.
func nextSnapshotWhere(t *testing.T, out *Outbox, want func(*agentv1.StateSnapshot) bool) *agentv1.StateSnapshot {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for {
		req, err := out.Next(ctx)
		if err != nil {
			t.Fatalf("no matching snapshot: %v", err)
		}
		if s := req.GetState(); s != nil && want(s) {
			return s
		}
	}
}

// Twenty events for one container arrive in one burst. The monitor must not
// list containers once per event. Coalescing comes from the resync channel
// (capacity 1) plus the 500 ms wait in Run, not from a per-container debounce.
func TestMonitorCoalescesEventBursts(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "burst.sock")
	eng := &scriptedEngine{listStateAfterFirst: true}
	eng.onEvents = func(_ int, send func(string), done <-chan struct{}) {
		for range 20 {
			send("start")
		}
		<-done
	}
	serveScriptedEngine(t, sock, eng)
	out := startScriptedMonitor(t, sock)

	s := nextSnapshotWhere(t, out, func(s *agentv1.StateSnapshot) bool {
		return len(s.GetContainers()) == 1 && s.GetContainers()[0].GetState() == "running"
	})
	if !s.GetDockerReachable() || s.GetContainers()[0].GetName() != "web" {
		t.Fatalf("snapshot = %+v, want reachable with container web running", s)
	}
	if n := eng.listCount(); n > 3 {
		t.Fatalf("ListContainers called %d times for a 20-event burst, want <= 3", n)
	}
}

// The event stream ends after one event. The monitor must reconnect and do a
// full ListContainers after the stream is open again, before it handles new
// events. The reconnect path calls Resync before it dials, so the snapshot
// follows the reconnect.
func TestMonitorResyncsAfterEventStreamEnds(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "resync.sock")
	eng := &scriptedEngine{}
	eng.onEvents = func(n int, send func(string), done <-chan struct{}) {
		if n == 1 {
			send("start") // then return: the stream ends
			return
		}
		<-done
	}
	serveScriptedEngine(t, sock, eng)
	startScriptedMonitor(t, sock)

	// Reconnect waits out the 1 s backoff; the second stream is then open.
	waitFor(t, 2*time.Second, "second event stream", func() bool { return eng.connCount() >= 2 })
	atReopen := eng.listCount()
	waitFor(t, 2*time.Second, "full ListContainers after the stream reopened", func() bool {
		return eng.listCount() > atReopen
	})
}
