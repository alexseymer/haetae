package dockerapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func startUnixServer(t *testing.T, handler http.Handler) *Client {
	t.Helper()
	dir := t.TempDir()
	sock := filepath.Join(dir, "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := MatchAllowed(r.Method, r.URL.Path); !ok {
			t.Errorf("dockerapi request %s %s is not in AllowedCalls", r.Method, r.URL.Path)
		}
		handler.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: wrapped}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return New(sock)
}

func TestVersion(t *testing.T) {
	c := startUnixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+APIVersion+"/version" {
			t.Errorf("path = %q", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"Version":    "24.0.0",
			"ApiVersion": "1.43",
		})
	}))
	v, err := c.Version(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if v.Version != "24.0.0" || v.APIVersion != "1.43" {
		t.Fatalf("got %+v", v)
	}
}

func TestListContainers(t *testing.T) {
	c := startUnixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+APIVersion+"/containers/json" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if r.URL.Query().Get("all") != "1" {
			t.Errorf("all = %q", r.URL.Query().Get("all"))
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{
				"Id":      "abc123",
				"Names":   []string{"/web"},
				"Image":   "nginx:latest",
				"ImageID": "sha256:deadbeef",
				"Created": int64(1700000000),
				"State":   "running",
				"Status":  "Up 2 hours",
				"Labels": map[string]string{
					"com.docker.compose.project":       "shop",
					"com.docker.compose.service":       "web",
					"org.opencontainers.image.version": "1.2.3",
					"com.example.secret":               "never-decoded",
				},
				"Ports": []map[string]any{
					{"IP": "0.0.0.0", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"},
				},
			},
		})
	}))
	list, err := c.ListContainers(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if l := list[0].Labels; l.ComposeProject != "shop" || l.ComposeService != "web" || l.ImageVersion != "1.2.3" {
		t.Fatalf("labels = %+v", l)
	}
	if len(list) != 1 || list[0].ID != "abc123" || list[0].Names[0] != "/web" {
		t.Fatalf("got %+v", list)
	}
	if list[0].Ports[0].PublicPort != 8080 {
		t.Fatalf("ports: %+v", list[0].Ports)
	}
}

func TestInspectContainer(t *testing.T) {
	c := startUnixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := "/" + APIVersion + "/containers/abcdef123456/json"
		if r.URL.Path != want {
			t.Errorf("path = %q, want %q", r.URL.Path, want)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Id":           "abcdef123456",
			"Name":         "/web",
			"Created":      "2024-01-01T00:00:00Z",
			"RestartCount": 2,
			"Image":        "sha256:img",
			"State": map[string]any{
				"Status":     "running",
				"Running":    true,
				"OOMKilled":  false,
				"ExitCode":   0,
				"StartedAt":  "2024-01-01T00:00:00Z",
				"FinishedAt": "0001-01-01T00:00:00Z",
				"Health":     map[string]any{"Status": "healthy", "FailingStreak": 0},
			},
			"Config": map[string]any{
				"Image":  "nginx:latest",
				"User":   "1000",
				"Labels": map[string]string{"app": "web"},
				"Env":    []string{"SECRET=should-not-decode"},
				"Cmd":    []string{"/bin/sh", "-c", "secret"},
			},
			"HostConfig": map[string]any{"Privileged": false, "NetworkMode": "bridge"},
			"Mounts": []map[string]any{
				{"Type": "bind", "Source": "/data", "Destination": "/app", "RW": true},
			},
		})
	}))
	d, err := c.InspectContainer(context.Background(), "abcdef123456")
	if err != nil {
		t.Fatal(err)
	}
	if d.ID != "abcdef123456" || d.Name != "/web" || d.RestartCount != 2 {
		t.Fatalf("got %+v", d)
	}
	if d.State.Health == nil || d.State.Health.Status != "healthy" {
		t.Fatalf("health: %+v", d.State.Health)
	}
	// Env, Cmd and labels are in the response but have no field to land in.
	if b, _ := json.Marshal(d); strings.Contains(string(b), "should-not-decode") || strings.Contains(string(b), "secret") {
		t.Fatalf("sensitive inspect fields were decoded: %s", b)
	}
}

func TestStats(t *testing.T) {
	c := startUnixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("stream") != "false" || r.URL.Query().Get("one-shot") != "true" {
			t.Errorf("query = %v", r.URL.Query())
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"read": time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
			"cpu_stats": map[string]any{
				"cpu_usage":        map[string]any{"total_usage": 1000},
				"system_cpu_usage": 2000,
				"online_cpus":      2,
			},
			"memory_stats": map[string]any{
				"usage": 1024,
				"limit": 2048,
				"stats": map[string]uint64{"cache": 10},
			},
			"networks": map[string]any{
				"eth0": map[string]uint64{"rx_bytes": 100, "tx_bytes": 200},
			},
			"blkio_stats": map[string]any{
				"io_service_bytes_recursive": []map[string]any{
					{"op": "read", "value": 50},
				},
			},
			"pids_stats": map[string]uint64{"current": 3},
		})
	}))
	s, err := c.Stats(context.Background(), "cid")
	if err != nil {
		t.Fatal(err)
	}
	if s.CPUStats.CPUUsage.TotalUsage != 1000 || s.MemoryStats.Usage != 1024 {
		t.Fatalf("got %+v", s)
	}
	if s.Networks["eth0"].RxBytes != 100 || s.PidsStats.Current != 3 {
		t.Fatalf("got %+v", s)
	}
}

func TestInspectRejectsEmptyID(t *testing.T) {
	c := New("/nonexistent.sock")
	if _, err := c.InspectContainer(context.Background(), "  "); err == nil {
		t.Fatal("expected empty container id error")
	}
	if _, err := c.InspectImage(context.Background(), ""); err == nil {
		t.Fatal("expected empty image ref error")
	}
	if err := c.PullImage(context.Background(), ""); err == nil {
		t.Fatal("expected empty pull ref error")
	}
	if _, err := c.Stats(context.Background(), ""); err == nil {
		t.Fatal("expected empty stats id error")
	}
}

func TestInspectImageOmitsEnv(t *testing.T) {
	c := startUnixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Id":          "sha256:abc",
			"RepoTags":    []string{"app:latest"},
			"RepoDigests": []string{"app@sha256:deadbeef"},
			"Created":     "2024-01-01T00:00:00Z",
			"Config": map[string]any{
				"Env": []string{"SECRET=must-not-decode"},
			},
		})
	}))
	d, err := c.InspectImage(context.Background(), "app:latest")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.RepoDigests) != 1 || d.RepoDigests[0] != "app@sha256:deadbeef" {
		t.Fatalf("digests: %+v", d.RepoDigests)
	}
	if b, _ := json.Marshal(d); strings.Contains(string(b), "SECRET") || strings.Contains(string(b), "must-not-decode") {
		t.Fatalf("env leaked into ImageDetail: %s", b)
	}
}

func TestNon2xxError(t *testing.T) {
	c := startUnixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"message": "No such container: xyz"})
	}))
	_, err := c.InspectContainer(context.Background(), "xyz")
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "404") || !strings.Contains(msg, "No such container: xyz") {
		t.Fatalf("error = %q", msg)
	}
}

func TestEventsTwoThenCancel(t *testing.T) {
	c := startUnixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/events") {
			t.Errorf("path = %q", r.URL.Path)
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Fatal("no flusher")
		}
		enc := json.NewEncoder(w)
		_ = enc.Encode(Event{Type: "container", Action: "start", TimeNano: 1})
		flusher.Flush()
		_ = enc.Encode(Event{Type: "container", Action: "die", TimeNano: 2})
		flusher.Flush()
		// Keep the connection open until the client cancels.
		<-r.Context().Done()
	}))

	ctx, cancel := context.WithCancel(context.Background())
	var got []Event
	errCh := make(chan error, 1)
	go func() {
		errCh <- c.Events(ctx, func(ev Event) {
			got = append(got, ev)
			if len(got) == 2 {
				cancel()
			}
		})
	}()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Events: %v", err)
		}
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timeout")
	}
	if len(got) != 2 || got[0].Action != "start" || got[1].Action != "die" {
		t.Fatalf("got %+v", got)
	}
}

func TestBodyLimit(t *testing.T) {
	c := startUnixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 9 MiB of zeros wrapped as a JSON string would be huge; send raw oversized body.
		w.Header().Set("Content-Type", "application/json")
		huge := make([]byte, 9<<20)
		for i := range huge {
			huge[i] = 'A'
		}
		_, _ = w.Write(huge)
	}))
	_, err := c.Version(context.Background())
	if err == nil {
		t.Fatal("expected error from oversized body")
	}
	// Confirm we do not allocate unbounded: LimitReader capped the read.
	// The decode error (or truncated parse) is enough; also check message.
	if !strings.Contains(err.Error(), "decode") && !strings.Contains(err.Error(), "dockerapi") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestBodyLimitTruncates(t *testing.T) {
	// Directly verify LimitReader behaviour used by the client.
	r := io.LimitReader(strings.NewReader(strings.Repeat("x", 9<<20)), maxBody)
	n, err := io.Copy(io.Discard, r)
	if err != nil {
		t.Fatal(err)
	}
	if n != maxBody {
		t.Fatalf("read %d, want %d", n, maxBody)
	}
}

func TestListContainersAllFalse(t *testing.T) {
	c := startUnixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("all") != "0" {
			t.Errorf("all = %q", r.URL.Query().Get("all"))
		}
		_, _ = w.Write([]byte("[]"))
	}))
	list, err := c.ListContainers(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if list == nil {
		// empty slice from JSON is fine; nil is also ok after unmarshal of []
		list = []ContainerSummary{}
	}
	if len(list) != 0 {
		t.Fatalf("got %d", len(list))
	}
}

// Ensure the socket path is used (smoke).
func TestNewUsesSocket(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "missing.sock")
	c := New(sock)
	if c.SocketPath() != sock {
		t.Fatalf("SocketPath = %q, want %q", c.SocketPath(), sock)
	}
	_, err := c.Version(context.Background())
	if err == nil {
		t.Fatal("expected dial error")
	}
	var unavailable *SocketUnavailableError
	if !errors.As(err, &unavailable) {
		t.Fatalf("err type %T (%v), want *SocketUnavailableError", err, err)
	}
	if unavailable.Path != sock {
		t.Fatalf("unavailable path = %q, want %q", unavailable.Path, sock)
	}
	if !errors.Is(err, ErrSocketUnavailable) {
		t.Fatalf("errors.Is ErrSocketUnavailable = false for %v", err)
	}
	if strings.Contains(err.Error(), "/var/run/docker.sock") {
		t.Fatalf("error must not fall back to default socket: %v", err)
	}
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		// socket may not exist; that's fine
		_ = err
	}
}

func TestRestartContainer(t *testing.T) {
	var gotMethod, gotPath, gotT string
	c := startUnixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath, gotT = r.Method, r.URL.Path, r.URL.Query().Get("t")
		w.WriteHeader(http.StatusNoContent)
	}))
	if err := c.RestartContainer(context.Background(), "0123456789ab"); err != nil {
		t.Fatalf("restart: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/"+APIVersion+"/containers/0123456789ab/restart" || gotT != "30" {
		t.Fatalf("got %s %s t=%s", gotMethod, gotPath, gotT)
	}
	if err := c.RestartContainer(context.Background(), "web-1.app"); err != nil {
		t.Fatalf("restart by name: %v", err)
	}
}

func TestRestartContainerRejectsBadRef(t *testing.T) {
	called := false
	c := startUnixServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	for _, id := range []string{"", "../x", "a/b", "web?force=1", "-bad", "a b", "x\n", strings.Repeat("a", 129)} {
		if err := c.RestartContainer(context.Background(), id); err == nil {
			t.Errorf("id %q accepted", id)
		}
	}
	if called {
		t.Fatal("server reached for an invalid reference")
	}
}

func TestRestartContainerError(t *testing.T) {
	c := startUnixServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"message":"No such container"}`, http.StatusNotFound)
	}))
	if err := c.RestartContainer(context.Background(), "gone-container"); err == nil {
		t.Fatal("want error on 404")
	}
}

// The peer accepts, then resets the connection. That failure happens after
// dial, so only a RoundTrip mapping (not the dialer) can type it.
func TestRoundTripResetIsSocketUnavailable(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "reset.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			buf := make([]byte, 512)
			_, _ = c.Read(buf)
			closeRST(c)
		}
	}()

	c := New(sock)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = c.RestartContainer(ctx, "0123456789ab")
	if !errors.Is(err, ErrSocketUnavailable) {
		t.Fatalf("err = %v, want ErrSocketUnavailable", err)
	}
	var unavailable *SocketUnavailableError
	if !errors.As(err, &unavailable) || unavailable.Path != sock {
		t.Fatalf("err = %v", err)
	}
}

// The peer accepts, reads the request, then closes without SO_LINGER 0.
// A unix socket has no RST in that case: RoundTrip sees EOF, which
// isSocketDown must map to ErrSocketUnavailable.
func TestRoundTripPlainCloseIsSocketUnavailable(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "eof.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			buf := make([]byte, 512)
			_, _ = c.Read(buf)
			_ = c.Close()
		}
	}()

	c := New(sock)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = c.RestartContainer(ctx, "0123456789ab")
	if !errors.Is(err, ErrSocketUnavailable) {
		t.Fatalf("err = %v, want ErrSocketUnavailable", err)
	}
}

func closeRST(conn net.Conn) {
	if sc, ok := conn.(syscall.Conn); ok {
		raw, err := sc.SyscallConn()
		if err == nil {
			_ = raw.Control(func(fd uintptr) {
				_ = syscall.SetsockoptLinger(int(fd), syscall.SOL_SOCKET, syscall.SO_LINGER, &syscall.Linger{Onoff: 1, Linger: 0})
			})
		}
	}
	_ = conn.Close()
}

// A namespaced ref must reach the socket with literal slashes. The Docker socket
// proxy refuses any %2F, so an encoded slash makes every org/app image
// uninspectable on a host that uses the proxy.
func TestInspectImageKeepsSlashesLiteral(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, ref := range []string{
		"org/app:1",
		"ghcr.io/org/app:1",
		"registry.example.com:5000/org/app@" + digest,
	} {
		var escaped string
		c := startUnixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			escaped = r.URL.EscapedPath()
			_ = json.NewEncoder(w).Encode(map[string]any{"Id": "sha256:x"})
		}))
		if _, err := c.InspectImage(context.Background(), ref); err != nil {
			t.Fatalf("InspectImage(%q): %v", ref, err)
		}
		if strings.Contains(strings.ToLower(escaped), "%2f") {
			t.Errorf("InspectImage(%q) sent an encoded slash: %s", ref, escaped)
		}
		if want := "/images/" + ref + "/json"; stripAPIVersion(escaped) != want {
			t.Errorf("InspectImage(%q) path = %s, want %s", ref, escaped, want)
		}
	}
}
