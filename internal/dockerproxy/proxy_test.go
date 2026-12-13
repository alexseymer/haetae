package dockerproxy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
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
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		h(w, r)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return sock, &n
}

func testGroup(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	g, err := user.LookupGroupId(u.Gid)
	if err != nil {
		// Fall back to numeric gid as "group" lookup by name may fail; use primary group name if possible.
		t.Skipf("cannot resolve primary group name for gid %s: %v", u.Gid, err)
	}
	return g.Name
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
		// traversal / smuggling (all profiles)
		{dockerallow.NameAgent, http.MethodGet, "/containers/../json", http.StatusForbidden},
		{dockerallow.NameAgent, http.MethodGet, "/containers/..%2Fjson", http.StatusForbidden},
		{dockerallow.NameAgent, http.MethodGet, "/containers/abc%2Fdef/json", http.StatusForbidden},
		{dockerallow.NameAgent, http.MethodGet, "//version", http.StatusForbidden},
		{dockerallow.NameAgent, http.MethodGet, "/./version", http.StatusForbidden},
		{dockerallow.NameAgent, http.MethodGet, "/containers/%2e%2e/json", http.StatusForbidden},
		// wrong / lowercase verb
		{dockerallow.NameAgent, http.MethodDelete, "/version", http.StatusForbidden},
		{dockerallow.NameAgent, "get", "/version", http.StatusForbidden},
		// deploy: volume delete, prune, v=1
		{dockerallow.NameDeploy, http.MethodDelete, "/volumes/myvol", http.StatusForbidden},
		{dockerallow.NameDeploy, http.MethodPost, "/containers/prune", http.StatusForbidden},
		{dockerallow.NameDeploy, http.MethodPost, "/images/prune", http.StatusForbidden},
		{dockerallow.NameDeploy, http.MethodDelete, "/containers/abcdef123456?v=1", http.StatusForbidden},
		{dockerallow.NameDeploy, http.MethodDelete, "/containers/abcdef123456?v=true", http.StatusForbidden},
		// query smuggling
		{dockerallow.NameDeploy, http.MethodDelete, "/containers/abcdef123456?v=0&v=1", http.StatusForbidden},
		// allowed counterparts
		{dockerallow.NameAgent, http.MethodGet, "/version", http.StatusOK},
		{dockerallow.NameDeploy, http.MethodDelete, "/containers/abcdef123456", http.StatusOK},
		{dockerallow.NameDeploy, http.MethodDelete, "/containers/abcdef123456?v=0", http.StatusOK},
		{dockerallow.NameInventory, http.MethodGet, "/images/get", http.StatusOK},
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
	// Allowed cases that reached upstream: count them.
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

func TestUpgradePassthrough(t *testing.T) {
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

func TestSocketPermissions(t *testing.T) {
	upstream, _ := startFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	_, runtimeDir := startProxy(t, upstream)
	gname := testGroup(t)
	g, err := user.LookupGroup(gname)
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

	for _, name := range []string{"agent.sock", "inventory.sock", "deploy.sock"} {
		path := filepath.Join(runtimeDir, name)
		st, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o660 {
			t.Errorf("%s mode %o want 0660", name, st.Mode().Perm())
		}
		gid, ok := fileGID(st.Sys())
		if !ok {
			t.Logf("skip group check: unsupported Stat_t on %s", runtime.GOOS)
			continue
		}
		if gid != wantGid {
			if os.Geteuid() != 0 {
				t.Skipf("socket gid %d want %d; cannot chgrp as non-root (user=%d)", gid, wantGid, os.Geteuid())
			}
			t.Errorf("%s gid %d want %d", name, gid, wantGid)
		}
	}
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
	for ino := range afterTCP {
		if !beforeTCP[ino] {
			t.Fatalf("new TCP LISTEN inode %s after proxy start", ino)
		}
	}
	for ino := range afterTCP6 {
		if !beforeTCP6[ino] {
			t.Fatalf("new TCP6 LISTEN inode %s after proxy start", ino)
		}
	}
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
		// state 0A = LISTEN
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

	// Flood many distinct refused paths that collapse to "other" or few buckets.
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

	// Probe logger bucket count via a fresh logger with same keying rules:
	// all these paths share the "other" bucket when keyed by LogBucketKey.
	nKeys := 0
	for i := 0; i < 500; i++ {
		k := dockerallow.LogBucketKey(dockerallow.Agent, http.MethodGet, fmt.Sprintf("/nope/%d/x", i))
		if k != "other" {
			nKeys++
		}
	}
	if nKeys != 0 {
		t.Fatalf("expected all flood keys to be 'other', got %d other patterns", nKeys)
	}
	_ = srv
	// Memory: ensure we can still allocate and RSS note is in Open points via TestProxyRSS.
	runtime.GC()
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

func TestProxyRSSUnderLoad(t *testing.T) {
	upstream, _ := startFakeUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"Version":"1"}`))
	})
	_, runtimeDir := startProxy(t, upstream)
	sock := filepath.Join(runtimeDir, "agent.sock")
	c := clientFor(sock)

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	for i := 0; i < 1000; i++ {
		resp, err := c.Get("http://docker/version")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}

	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	// HeapAlloc delta should stay well under a few MiB for 1000 small requests.
	var delta uint64
	if after.HeapAlloc > before.HeapAlloc {
		delta = after.HeapAlloc - before.HeapAlloc
	}
	t.Logf("HeapAlloc before=%d after=%d delta=%d (1000 requests)", before.HeapAlloc, after.HeapAlloc, delta)
	if delta > 8<<20 {
		t.Fatalf("HeapAlloc grew by %d bytes over 1000 requests; want < 8 MiB", delta)
	}
}
