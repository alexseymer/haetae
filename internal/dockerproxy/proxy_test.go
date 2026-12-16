package dockerproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexseymer/haetae/internal/dockerallow"
)

// startFakeUpstream serves a unix socket HTTP server and counts hits.
func startFakeUpstream(t *testing.T, h http.HandlerFunc) (sock string, hits *atomic.Uint64) {
	t.Helper()
	dir := t.TempDir()
	sock = filepath.Join(dir, "upstream.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Uint64
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n.Add(1)
			h(w, r)
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return sock, &n
}

func testGroup(t *testing.T) string {
	t.Helper()
	// Prefer a real secondary group so chgrp is meaningful; else primary.
	if name, ok := secondaryGroupName(); ok {
		return name
	}
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	g, err := user.LookupGroupId(u.Gid)
	if err != nil {
		t.Skipf("cannot resolve primary group name for gid %s: %v", u.Gid, err)
	}
	return g.Name
}

func secondaryGroupName() (string, bool) {
	out, err := exec.Command("id", "-G").Output()
	if err != nil {
		return "", false
	}
	u, err := user.Current()
	if err != nil {
		return "", false
	}
	primary := u.Gid
	for _, f := range strings.Fields(string(out)) {
		if f == primary {
			continue
		}
		g, err := user.LookupGroupId(f)
		if err != nil {
			continue
		}
		return g.Name, true
	}
	return "", false
}

func startProxy(t *testing.T, upstream string) (*Server, string) {
	t.Helper()
	runtimeDir := t.TempDir()
	srv, err := New(Config{
		Upstream:   upstream,
		RuntimeDir: runtimeDir,
		Group:      testGroup(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv, runtimeDir
}

func clientFor(sock string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
		Timeout: 5 * time.Second,
	}
}

func do(t *testing.T, sock, method, path string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, "http://docker"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := clientFor(sock).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestRefusalMatrix(t *testing.T) {
	upstream, hits := startFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"Ok":true}`))
	})
	_, runtimeDir := startProxy(t, upstream)

	type tc struct {
		profile string
		method  string
		path    string
		want    int
	}
	cases := []tc{
		{dockerallow.NameAgent, http.MethodGet, "/containers/../json", http.StatusForbidden},
		{dockerallow.NameAgent, http.MethodGet, "/containers/..%2Fjson", http.StatusForbidden},
		{dockerallow.NameAgent, http.MethodGet, "/containers/abc%2Fdef/json", http.StatusForbidden},
		{dockerallow.NameAgent, http.MethodGet, "//version", http.StatusForbidden},
		{dockerallow.NameAgent, http.MethodGet, "/./version", http.StatusForbidden},
		{dockerallow.NameAgent, http.MethodGet, "/containers/%2e%2e/json", http.StatusForbidden},
		{dockerallow.NameAgent, http.MethodDelete, "/version", http.StatusForbidden},
		{dockerallow.NameAgent, "get", "/version", http.StatusForbidden},
		{dockerallow.NameDeploy, http.MethodDelete, "/volumes/myvol", http.StatusForbidden},
		{dockerallow.NameDeploy, http.MethodPost, "/containers/prune", http.StatusForbidden},
		{dockerallow.NameDeploy, http.MethodPost, "/images/prune", http.StatusForbidden},
		{dockerallow.NameDeploy, http.MethodDelete, "/containers/abcdef123456?v=1", http.StatusForbidden},
		{dockerallow.NameDeploy, http.MethodDelete, "/containers/abcdef123456?v=true", http.StatusForbidden},
		{dockerallow.NameDeploy, http.MethodDelete, "/containers/abcdef123456?v=0&v=1", http.StatusForbidden},
		{dockerallow.NameAgent, http.MethodGet, "/version", http.StatusOK},
		{dockerallow.NameDeploy, http.MethodDelete, "/containers/abcdef123456", http.StatusOK},
		{dockerallow.NameDeploy, http.MethodDelete, "/containers/abcdef123456?v=0", http.StatusOK},
		{dockerallow.NameInventory, http.MethodGet, "/images/get", http.StatusOK},
		{dockerallow.NameObserve, http.MethodPost, "/containers/abcdef123456/restart", http.StatusForbidden},
		{dockerallow.NameObserve, http.MethodPost, "/images/create?fromImage=alpine&tag=3.20", http.StatusForbidden},
		{dockerallow.NameObserve, http.MethodGet, "/containers/json", http.StatusOK},
	}

	before := hits.Load()
	for _, c := range cases {
		sock := filepath.Join(runtimeDir, c.profile+".sock")
		resp := do(t, sock, c.method, c.path)
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("%s %s %s: status %d want %d body=%s", c.profile, c.method, c.path, resp.StatusCode, c.want, body)
		}
		if c.want == http.StatusForbidden {
			var msg struct {
				Message string `json:"message"`
			}
			_ = json.Unmarshal(body, &msg)
			if msg.Message != "haetae-dockerproxy: call not allowed" {
				t.Errorf("refuse message = %q", msg.Message)
			}
		}
	}
	allowed := 0
	for _, c := range cases {
		if c.want == http.StatusOK {
			allowed++
		}
	}
	gotHits := hits.Load() - before
	if gotHits != uint64(allowed) {
		t.Errorf("upstream hits = %d, want %d (only allowed calls)", gotHits, allowed)
	}
}

func TestEncodedPathDifferentialRefused(t *testing.T) {
	upstream, hits := startFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	_, runtimeDir := startProxy(t, upstream)
	sock := filepath.Join(runtimeDir, "deploy.sock")

	paths := []string{
		"/containers/abcdef123456/start%3F/kill",
		"/containers/abcdef123456/start%23/kill",
		"/containers/abcdef123456/start%5c/kill",
		"/containers/abcdef123456/start%00/kill",
		"/containers/abcdef123456/start%0a/kill",
	}
	before := hits.Load()
	for _, path := range paths {
		resp := do(t, sock, http.MethodPost, path)
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: status %d want 403 body=%s", path, resp.StatusCode, body)
		}
	}
	if hits.Load() != before {
		t.Fatalf("upstream hits = %d, want 0", hits.Load()-before)
	}
}

func TestRefusedNeverReachesUpstream(t *testing.T) {
	upstream, hits := startFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	_, runtimeDir := startProxy(t, upstream)
	sock := filepath.Join(runtimeDir, "agent.sock")
	before := hits.Load()
	for i := 0; i < 20; i++ {
		resp := do(t, sock, http.MethodPost, "/containers/create")
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	if hits.Load() != before {
		t.Fatalf("upstream received %d refused calls", hits.Load()-before)
	}
}

func TestStreamingFlush(t *testing.T) {
	upstream, _ := startFakeUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Fatal("no flusher")
		}
		w.WriteHeader(http.StatusOK)
		flusher.Flush()
		for i := 0; i < 3; i++ {
			fmt.Fprintf(w, "chunk-%d\n", i)
			flusher.Flush()
			time.Sleep(20 * time.Millisecond)
		}
	})
	_, runtimeDir := startProxy(t, upstream)
	sock := filepath.Join(runtimeDir, "agent.sock")

	req, err := http.NewRequest(http.MethodGet, "http://docker/containers/abcdef123456/logs?follow=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := clientFor(sock).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	br := bufio.NewReader(resp.Body)
	got := make([]string, 0, 3)
	deadline := time.Now().Add(2 * time.Second)
	for len(got) < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for chunks; got %v", got)
		}
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read: %v after %v", err, got)
		}
		got = append(got, strings.TrimSpace(line))
	}
	if got[0] != "chunk-0" || got[2] != "chunk-2" {
		t.Fatalf("chunks = %v", got)
	}
}

func TestUpgradeRefusedOnNonUpgradePaths(t *testing.T) {
	upstream, hits := startFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	_, runtimeDir := startProxy(t, upstream)

	profiles := []string{dockerallow.NameAgent, dockerallow.NameObserve, dockerallow.NameInventory, dockerallow.NameDeploy}
	for _, profile := range profiles {
		sock := filepath.Join(runtimeDir, profile+".sock")
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		before := hits.Load()
		_, _ = io.WriteString(c, "GET /containers/json HTTP/1.1\r\nHost: docker\r\nUpgrade: tcp\r\nConnection: Upgrade\r\n\r\n")
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("%s: read response: %v", profile, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		_ = c.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: Upgrade on /containers/json status %d want 403", profile, resp.StatusCode)
		}
		if hits.Load() != before {
			t.Errorf("%s: upstream hit on refused upgrade", profile)
		}
	}
}

func TestUpgradeAllowedOnDeploySession(t *testing.T) {
	upstreamSock := filepath.Join(t.TempDir(), "up.sock")
	ln, err := net.Listen("unix", upstreamSock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var hit atomic.Uint64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				hit.Add(1)
				if strings.ToLower(req.Header.Get("Upgrade")) != "tcp" {
					_ = req.Body.Close()
					_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
					return
				}
				_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
				buf := make([]byte, 5)
				n, _ := br.Read(buf)
				_, _ = c.Write([]byte("echo:" + string(buf[:n])))
			}(c)
		}
	}()

	_, runtimeDir := startProxy(t, upstreamSock)
	sock := filepath.Join(runtimeDir, "deploy.sock")

	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "POST /session HTTP/1.1\r\nHost: docker\r\nUpgrade: tcp\r\nConnection: Upgrade\r\nContent-Length: 0\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Body != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", resp.StatusCode)
	}
	_, _ = io.WriteString(c, "hello")
	buf := make([]byte, 16)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := br.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(buf[:n]); got != "echo:hello" {
		t.Fatalf("got %q", got)
	}
	if hit.Load() == 0 {
		t.Fatal("upstream not hit")
	}
}

func TestPipelinedBytesAfterRefuseNotForwarded(t *testing.T) {
	upstream, hits := startFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	})
	_, runtimeDir := startProxy(t, upstream)
	sock := filepath.Join(runtimeDir, "agent.sock")

	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	before := hits.Load()
	// Refused upgrade, then a would-be-allowed GET pipelined on the same conn.
	_, _ = io.WriteString(c,
		"GET /containers/json HTTP/1.1\r\nHost: docker\r\nUpgrade: tcp\r\nConnection: Upgrade\r\n\r\n"+
			"GET /version HTTP/1.1\r\nHost: docker\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("first status %d", resp.StatusCode)
	}
	// Give the server a moment; pipelined second request must not reach upstream.
	time.Sleep(50 * time.Millisecond)
	if hits.Load() != before {
		t.Fatalf("upstream hits after refused+pipelined = %d", hits.Load()-before)
	}
}

func TestSocketPermissions(t *testing.T) {
	name, ok := secondaryGroupName()
	if !ok {
		t.Skip("no secondary group for this user (id -G); cannot meaningfully test chgrp")
	}
	upstream, _ := startFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	runtimeDir := t.TempDir()
	srv, err := New(Config{
		Upstream:   upstream,
		RuntimeDir: runtimeDir,
		Group:      name,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	g, err := user.LookupGroup(name)
	if err != nil {
		t.Fatal(err)
	}
	wantGid, _ := strconv.Atoi(g.Gid)

	fi, err := os.Stat(runtimeDir)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o750 {
		t.Errorf("runtime dir mode %o want 0750", fi.Mode().Perm())
	}

	for _, sockName := range []string{"agent.sock", "observe.sock", "inventory.sock", "deploy.sock"} {
		path := filepath.Join(runtimeDir, sockName)
		st, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o660 {
			t.Errorf("%s mode %o want 0660", sockName, st.Mode().Perm())
		}
		gid, ok := fileGID(st.Sys())
		if !ok {
			t.Logf("skip group check: unsupported Stat_t on %s", runtime.GOOS)
			continue
		}
		if gid != wantGid {
			t.Errorf("%s gid %d want %d (group %s)", sockName, gid, wantGid, name)
		}
	}
}

func TestBindModeNeverWiderThan0660(t *testing.T) {
	upstream, _ := startFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	runtimeDir := t.TempDir()
	srv, err := New(Config{
		Upstream:   upstream,
		RuntimeDir: runtimeDir,
		Group:      testGroup(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	var modes []os.FileMode
	var mu sync.Mutex
	srv.SetListenHook(func(sock string) {
		st, err := os.Lstat(sock)
		if err != nil {
			return
		}
		mu.Lock()
		modes = append(modes, st.Mode().Perm())
		mu.Unlock()
	})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	if len(modes) != 4 {
		t.Fatalf("listenHook saw %d sockets, want 4", len(modes))
	}
	for i, m := range modes {
		// Never wider than 0660: no bits outside owner/group rw.
		if m&^0o660 != 0 {
			t.Errorf("socket %d bind mode %o wider than 0660", i, m)
		}
	}
}

func TestUmaskHelperDirect(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "probe.sock")
	err := WithSocketUmaskForTest(func() error {
		ln, err := net.Listen("unix", path)
		if err != nil {
			return err
		}
		defer ln.Close()
		st, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if st.Mode().Perm()&^0o660 != 0 {
			return fmt.Errorf("mode %o wider than 0660", st.Mode().Perm())
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestMissingGroupClearError(t *testing.T) {
	_, err := New(Config{
		Upstream:   "/tmp/x.sock",
		RuntimeDir: t.TempDir(),
		Group:      "haetae-no-such-group-xyz",
	})
	if err == nil {
		t.Fatal("expected error for missing group")
	}
	if !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("error = %v, want clear missing-group message", err)
	}
}

func TestSymlinkedRuntimeDirRefused(t *testing.T) {
	upstream, _ := startFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o750); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{
		Upstream:   upstream,
		RuntimeDir: link,
		Group:      testGroup(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err == nil {
		_ = srv.Close()
		t.Fatal("expected symlink runtime dir to be refused")
	}
}

func TestLiveSocketNotStolen(t *testing.T) {
	upstream, _ := startFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	})
	runtimeDir := t.TempDir()
	cfg := Config{Upstream: upstream, RuntimeDir: runtimeDir, Group: testGroup(t)}
	srv1, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv1.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv1.Close() })

	srv2, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv2.Start(); err == nil {
		_ = srv2.Close()
		t.Fatal("second Start should not steal live sockets")
	} else if !strings.Contains(err.Error(), "in use") {
		t.Fatalf("error = %v, want in-use", err)
	}
}

func TestStaleSocketRemoved(t *testing.T) {
	upstream, _ := startFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	})
	runtimeDir := t.TempDir()
	stale := filepath.Join(runtimeDir, "agent.sock")
	ln, err := net.Listen("unix", stale)
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close() // dead listener; dial will fail

	srv, err := New(Config{Upstream: upstream, RuntimeDir: runtimeDir, Group: testGroup(t)})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
}

func TestNoTCPListener(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux /proc only")
	}
	beforeTCP := listenInodes("/proc/self/net/tcp")
	beforeTCP6 := listenInodes("/proc/self/net/tcp6")

	upstream, _ := startFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	startProxy(t, upstream)

	afterTCP := listenInodes("/proc/self/net/tcp")
	afterTCP6 := listenInodes("/proc/self/net/tcp6")
	// /proc/self/net/tcp lists the whole network namespace. Other test
	// programs run in parallel and open listeners of their own, so only a
	// listener whose socket this process holds counts.
	own := ownSocketInodes()
	for ino := range afterTCP {
		if !beforeTCP[ino] && own[ino] {
			t.Fatalf("new TCP LISTEN inode %s after proxy start", ino)
		}
	}
	for ino := range afterTCP6 {
		if !beforeTCP6[ino] && own[ino] {
			t.Fatalf("new TCP6 LISTEN inode %s after proxy start", ino)
		}
	}
}

// TestOwnListenerIsSeen is the negative control of TestNoTCPListener: a
// listener this process opens must be found by the same measurement.
func TestOwnListenerIsSeen(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux /proc only")
	}
	before := listenInodes("/proc/self/net/tcp")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	own := ownSocketInodes()
	for ino := range listenInodes("/proc/self/net/tcp") {
		if !before[ino] && own[ino] {
			return
		}
	}
	t.Fatal("a TCP listener opened by this process was not seen")
}

// ownSocketInodes returns the inodes of the sockets this process holds open.
func ownSocketInodes() map[string]bool {
	out := map[string]bool{}
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return out
	}
	for _, e := range ents {
		link, err := os.Readlink("/proc/self/fd/" + e.Name())
		if err != nil {
			continue
		}
		if rest, ok := strings.CutPrefix(link, "socket:["); ok {
			out[strings.TrimSuffix(rest, "]")] = true
		}
	}
	return out
}

func listenInodes(path string) map[string]bool {
	out := map[string]bool{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	_ = sc.Scan() // skip header
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		if fields[3] != "0A" {
			continue
		}
		out[fields[9]] = true
	}
	return out
}

func TestRefusalFloodBoundedBuckets(t *testing.T) {
	upstream, _ := startFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	srv, runtimeDir := startProxy(t, upstream)
	sock := filepath.Join(runtimeDir, "agent.sock")

	var wg sync.WaitGroup
	for i := 0; i < 500; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			path := fmt.Sprintf("/nope/%d/x", i)
			resp := do(t, sock, http.MethodGet, path)
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}(i)
	}
	wg.Wait()

	n := srv.RefuseBucketCount(dockerallow.NameAgent)
	if n == 0 {
		t.Fatal("RefuseBucketCount = 0; logger never recorded buckets (vacuous)")
	}
	if n > len(dockerallow.Agent.Rules)+1 {
		t.Fatalf("bucket count %d > rules+1 (%d)", n, len(dockerallow.Agent.Rules)+1)
	}
}

func TestCheckMode(t *testing.T) {
	upstream, _ := startFakeUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/version" && !strings.HasSuffix(r.URL.Path, "/version") {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"Version": "1.0"})
	})
	_, runtimeDir := startProxy(t, upstream)
	if err := DialCheck(runtimeDir); err != nil {
		t.Fatal(err)
	}
	if err := DialCheck(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected check failure on missing sockets")
	}
}

func readVmRSS() (uint64, error) {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				return 0, fmt.Errorf("bad VmRSS line")
			}
			kb, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				return 0, err
			}
			return kb * 1024, nil
		}
	}
	return 0, fmt.Errorf("VmRSS not found")
}

func TestProxyRSSUnderLoad(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux /proc only")
	}
	upstream, _ := startFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"Version":"1"}`))
	})
	_, runtimeDir := startProxy(t, upstream)
	sock := filepath.Join(runtimeDir, "agent.sock")
	c := clientFor(sock)

	// One warm-up request so the connection, goroutines and pools exist before we
	// measure; what we look for is growth PER REQUEST (a leak), not set-up cost.
	if resp, err := c.Get("http://docker/version"); err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	runtime.GC()
	beforeRSS, err := readVmRSS()
	if err != nil {
		t.Fatal(err)
	}
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	goroutinesBefore := runtime.NumGoroutine()

	for i := 0; i < 2000; i++ {
		resp, err := c.Get("http://docker/version")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}

	runtime.GC()
	afterRSS, err := readVmRSS()
	if err != nil {
		t.Fatal(err)
	}
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	var heapDelta uint64
	if after.HeapAlloc > before.HeapAlloc {
		heapDelta = after.HeapAlloc - before.HeapAlloc
	}
	var rssDelta uint64
	if afterRSS > beforeRSS {
		rssDelta = afterRSS - beforeRSS
	}
	goroutinesAfter := runtime.NumGoroutine()
	// The VmRSS delta is logged only. It covers the whole test process (client, fake
	// upstream, Go runtime arenas and thread stacks) and varies a lot between
	// machines, so it says nothing about the proxy. The proxy's own resident memory
	// is asserted on the real binary in TestProxyBinaryCheckAndRSS. What this test
	// can show is a leak: heap or goroutines that grow with the number of requests.
	t.Logf("test process (not the binary): HeapAlloc delta=%d VmRSS delta=%d goroutines %d -> %d (2000 requests)",
		heapDelta, rssDelta, goroutinesBefore, goroutinesAfter)
	if heapDelta > 4<<20 {
		t.Fatalf("heap grew by %d bytes over 2000 requests; want < 4 MiB (a per-request leak)", heapDelta)
	}
	if goroutinesAfter > goroutinesBefore+16 {
		t.Fatalf("goroutines grew from %d to %d over 2000 requests (a per-request leak)", goroutinesBefore, goroutinesAfter)
	}
}

func TestAutoRemoveCreateRefused(t *testing.T) {
	var gotBody []byte
	var mu sync.Mutex
	upstream, hits := startFakeUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotBody, _ = io.ReadAll(r.Body)
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"Id":"x"}`))
	})
	_, runtimeDir := startProxy(t, upstream)
	sock := filepath.Join(runtimeDir, "deploy.sock")

	bad := `{"Image":"busybox","HostConfig":{"AutoRemove":true}}`
	before := hits.Load()
	req, err := http.NewRequest(http.MethodPost, "http://docker/containers/create", strings.NewReader(bad))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := clientFor(sock).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("AutoRemove status %d want 403", resp.StatusCode)
	}
	if hits.Load() != before {
		t.Fatal("AutoRemove create reached upstream")
	}

	// Invalid JSON refused.
	req, _ = http.NewRequest(http.MethodPost, "http://docker/containers/create", strings.NewReader("{"))
	resp, err = clientFor(sock).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("invalid JSON status %d", resp.StatusCode)
	}

	// Oversized JSON refused.
	var over bytes.Buffer
	over.WriteString(`{"Image":"`)
	over.Write(bytes.Repeat([]byte("a"), int(MaxSmallBodyForTest())+2))
	over.WriteString(`"}`)
	req, _ = http.NewRequest(http.MethodPost, "http://docker/containers/create", bytes.NewReader(over.Bytes()))
	resp, err = clientFor(sock).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("oversized status %d", resp.StatusCode)
	}

	good := `{"Image":"busybox","HostConfig":{"AutoRemove":false}}`
	before = hits.Load()
	req, _ = http.NewRequest(http.MethodPost, "http://docker/containers/create", strings.NewReader(good))
	req.Header.Set("Content-Type", "application/json")
	resp, err = clientFor(sock).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("good create status %d", resp.StatusCode)
	}
	if hits.Load() != before+1 {
		t.Fatal("good create did not reach upstream")
	}
	mu.Lock()
	defer mu.Unlock()
	if string(gotBody) != good {
		t.Fatalf("upstream body %q want %q", gotBody, good)
	}
}

func TestGracefulShutdownWithOpenStream(t *testing.T) {
	started := make(chan struct{})
	upstream, _ := startFakeUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		flusher, _ := w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
		if flusher != nil {
			flusher.Flush()
		}
		close(started)
		select {
		case <-r.Context().Done():
		case <-time.After(60 * time.Second):
		}
	})
	runtimeDir := t.TempDir()
	srv, err := New(Config{
		Upstream:   upstream,
		RuntimeDir: runtimeDir,
		Group:      testGroup(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	// Do not use startProxy cleanup: we exercise Shutdown ourselves.
	sock := filepath.Join(runtimeDir, "agent.sock")

	clientCtx, clientCancel := context.WithCancel(context.Background())
	defer clientCancel()
	go func() {
		req, _ := http.NewRequestWithContext(clientCtx, http.MethodGet, "http://docker/events", nil)
		resp, err := clientFor(sock).Do(req)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not start")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Shutdown(ctx) }()
	select {
	case err := <-done:
		_ = err // may be context deadline; must not hang
	case <-time.After(15 * time.Second):
		t.Fatal("Shutdown hung on open stream")
	}
	clientCancel()
}

func TestMaxHeaderBytes(t *testing.T) {
	upstream, hits := startFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	_, runtimeDir := startProxy(t, upstream)
	sock := filepath.Join(runtimeDir, "agent.sock")

	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	before := hits.Load()
	// Go's Server allows MaxHeaderBytes + 4096 "bufio slop"; exceed that.
	huge := strings.Repeat("a", MaxHeaderBytesForTest()+8192)
	_, _ = fmt.Fprintf(c, "GET /version HTTP/1.1\r\nHost: docker\r\nX-Huge: %s\r\n\r\n", huge)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, _ := c.Read(buf)
	// Server should reject (431 / connection close); must not hit upstream.
	time.Sleep(50 * time.Millisecond)
	if hits.Load() != before {
		t.Fatalf("oversized header reached upstream; read %q", buf[:n])
	}
	if n > 0 && !strings.Contains(string(buf[:n]), "431") && !strings.Contains(string(buf[:n]), "Bad Request") {
		// Connection reset with empty read is also acceptable.
		t.Logf("reject response: %q", buf[:n])
	}
}

func TestConnectionCap(t *testing.T) {
	// Unit-test the semaphore listener with a tiny cap. Dial may succeed (kernel
	// backlog) while Accept blocks on the semaphore; the handler must not run
	// beyond the cap until a slot frees.
	const capN = 2
	dir := t.TempDir()
	sock := filepath.Join(dir, "lim.sock")
	raw, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ln := WrapLimitedListenerForTest(raw, capN)
	t.Cleanup(func() { _ = ln.Close() })

	var active atomic.Int64
	var peak atomic.Int64
	release := make(chan struct{})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				n := active.Add(1)
				for {
					p := peak.Load()
					if n <= p || peak.CompareAndSwap(p, n) {
						break
					}
				}
				defer active.Add(-1)
				<-release
			}(c)
		}
	}()

	var conns []net.Conn
	for i := 0; i < capN; i++ {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	deadline := time.Now().Add(2 * time.Second)
	for peak.Load() < int64(capN) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if peak.Load() != int64(capN) {
		close(release)
		t.Fatalf("peak=%d want %d", peak.Load(), capN)
	}

	extra, err := net.Dial("unix", sock)
	if err != nil {
		close(release)
		t.Fatal(err)
	}
	conns = append(conns, extra)
	time.Sleep(100 * time.Millisecond)
	if peak.Load() > int64(capN) {
		close(release)
		t.Fatalf("peak %d exceeded cap %d", peak.Load(), capN)
	}
	if active.Load() != int64(capN) {
		close(release)
		t.Fatalf("active=%d want %d (extra conn must wait on semaphore)", active.Load(), capN)
	}
	close(release)
	deadline = time.Now().Add(2 * time.Second)
	for active.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

func TestProxyBinaryCheckAndRSS(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux /proc only")
	}
	upstream, _ := startFakeUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/version") || r.URL.Path == "/version" {
			_ = json.NewEncoder(w).Encode(map[string]string{"Version": "1"})
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	binDir := t.TempDir()
	bin := filepath.Join(binDir, "haetae-dockerproxy")
	build := exec.Command("go", "build", "-o", bin, "github.com/alexseymer/haetae/cmd/haetae-dockerproxy")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	runtimeDir := t.TempDir()
	cmd := exec.Command(bin,
		"--upstream", upstream,
		"--runtime-dir", runtimeDir,
		"--group", testGroup(t),
	)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		_, _ = cmd.Process.Wait()
	})

	deadline := time.Now().Add(5 * time.Second)
	for {
		if err := DialCheck(runtimeDir); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("proxy did not become ready")
		}
		time.Sleep(50 * time.Millisecond)
	}

	check := exec.Command(bin, "--check", "--runtime-dir", runtimeDir)
	if err := check.Run(); err != nil {
		t.Fatalf("--check exit want 0: %v", err)
	}
	bad := exec.Command(bin, "--check", "--runtime-dir", filepath.Join(t.TempDir(), "missing"))
	if err := bad.Run(); err == nil {
		t.Fatal("--check on missing sockets want exit 1")
	} else {
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 1 {
			t.Fatalf("--check exit = %v, want 1", err)
		}
	}

	sock := filepath.Join(runtimeDir, "agent.sock")
	c := clientFor(sock)
	for i := 0; i < 500; i++ {
		resp, err := c.Get("http://docker/version")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}

	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	var rss uint64
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			f := strings.Fields(line)
			kb, _ := strconv.ParseUint(f[1], 10, 64)
			rss = kb * 1024
			break
		}
	}
	t.Logf("proxy binary pid %d VmRSS=%d after 500 requests", cmd.Process.Pid, rss)
	if rss == 0 || rss >= 20<<20 {
		t.Fatalf("proxy VmRSS %d, want 0 < rss < 20 MiB", rss)
	}
}
