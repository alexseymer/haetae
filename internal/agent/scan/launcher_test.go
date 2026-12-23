package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	mode := os.Getenv("HELPER_MODE")
	switch mode {
	case "env":
		payload := strings.Join(os.Environ(), "\n") + "\n"
		if tmp := os.Getenv("TMPDIR"); tmp != "" {
			if st, err := os.Stat(tmp); err == nil {
				payload += fmt.Sprintf("TMPDIR_MODE=%o\n", st.Mode().Perm())
			}
		}
		if err := os.WriteFile(os.Getenv("HELPER_ENVFILE"), []byte(payload), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fallthrough
	case "ok":
		doc := HelperDocument{
			ToolVersion:  "test-1",
			ImageID:      "sha256:abc",
			Distro:       HelperDistro{Name: "alpine", Version: "3.20"},
			Packages:     []HelperPkg{{Name: "musl", Version: "1.2.5", Type: "apk", PURL: "pkg:apk/musl@1.2.5"}},
			PeakRSSBytes: 12345,
			StartedMs:    1,
			FinishedMs:   2,
		}
		_ = json.NewEncoder(os.Stdout).Encode(doc)
		os.Exit(0)
	case "lockfd": // fd 3 must be the scratch directory
		var inherited, dir syscall.Stat_t
		if err := syscall.Fstat(3, &inherited); err != nil {
			fmt.Fprintln(os.Stderr, "fd 3:", err)
			os.Exit(1)
		}
		if err := syscall.Stat(os.Getenv("TMPDIR"), &dir); err != nil || dir.Ino != inherited.Ino || dir.Dev != inherited.Dev {
			fmt.Fprintln(os.Stderr, "fd 3 is not the scratch directory")
			os.Exit(1)
		}
		_ = json.NewEncoder(os.Stdout).Encode(HelperDocument{ToolVersion: "test-1", ImageID: "sha256:abc"})
		os.Exit(0)
	case "fail":
		fmt.Fprintln(os.Stderr, "boom")
		os.Exit(1)
	case "unsupported":
		fmt.Fprintln(os.Stderr, "cannot read image")
		os.Exit(2)
	case "toomany":
		fmt.Fprintln(os.Stderr, "too many packages")
		os.Exit(3)
	case "hold": // report the scratch directory, then stay alive
		if err := os.WriteFile(os.Getenv("HELPER_PIDFILE"), []byte(os.Getenv("TMPDIR")), 0o600); err != nil {
			os.Exit(1)
		}
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case "timeout":
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case "malformed":
		fmt.Fprintln(os.Stdout, "{not-json")
		os.Exit(0)
	case "toolarge":
		chunk := strings.Repeat("x", 1<<20)
		for i := 0; i < 9; i++ {
			_, _ = os.Stdout.WriteString(chunk)
		}
		os.Exit(0)
	case "alloc": // touch 512 MiB, far above the 64 MiB test limit
		var keep [][]byte
		for i := 0; i < 512; i++ {
			b := make([]byte, 1<<20)
			for j := range b {
				b[j] = 1
			}
			keep = append(keep, b)
		}
		_ = keep
		os.Exit(0)
	case "orphan": // leave a grandchild behind in the helper's cgroup
		c := exec.Command("sleep", "300")
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := c.Start(); err != nil {
			os.Exit(1)
		}
		_ = os.WriteFile(os.Getenv("HELPER_PIDFILE"), []byte(strconv.Itoa(c.Process.Pid)), 0o644)
		os.Exit(1)
	case "sticky": // keep a live PID in the leaf after this process exits
		c := exec.Command("sleep", "30")
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := c.Start(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		pid := c.Process.Pid
		if f, err := os.OpenFile(os.Getenv("HELPER_PIDFILE"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			_, _ = fmt.Fprintf(f, "%d\n", pid)
			_ = f.Close()
		}
		if f, err := os.OpenFile(os.Getenv("HELPER_CALLS"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			_, _ = f.WriteString("start\n")
			_ = f.Close()
		}
		// startInCgroup writes this process into cgroup.procs after Start
		// returns. Wait until that write lands, then replace it with the
		// sleeper so teardown still sees a live PID.
		root := os.Getenv("HELPER_CGROOT")
		self := strconv.Itoa(os.Getpid())
		deadline := time.Now().Add(2 * time.Second)
		planted := false
		for time.Now().Before(deadline) && !planted {
			matches, _ := filepath.Glob(filepath.Join(root, "haetae-inventory-*"))
			for _, m := range matches {
				st, err := os.Stat(m)
				if err != nil || !st.IsDir() {
					continue
				}
				raw, err := os.ReadFile(filepath.Join(m, "cgroup.procs"))
				if err != nil || strings.TrimSpace(string(raw)) != self {
					continue
				}
				if err := os.WriteFile(filepath.Join(m, "cgroup.procs"), []byte(strconv.Itoa(pid)+"\n"), 0o644); err == nil {
					planted = true
				}
			}
			if !planted {
				time.Sleep(10 * time.Millisecond)
			}
		}
		if !planted {
			fmt.Fprintln(os.Stderr, "cgroup.procs never listed the helper")
			os.Exit(1)
		}
		os.Exit(0)
	default:
		fmt.Fprintln(os.Stderr, "unknown HELPER_MODE")
		os.Exit(1)
	}
}

func mustFakeCgroup(t *testing.T, root, events, peak string) {
	t.Helper()
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(root, "cgroup.procs"), []byte{}, 0o644)
	_ = os.WriteFile(filepath.Join(root, "memory.events"), []byte(events), 0o644)
	_ = os.WriteFile(filepath.Join(root, "memory.peak"), []byte(peak+"\n"), 0o644)
}

func writeHelperShim(t *testing.T, mode string) string {
	t.Helper()
	dir := t.TempDir()
	shim := filepath.Join(dir, "haetae-inventory")
	self, err := exec.LookPath(os.Args[0])
	if err != nil {
		self = os.Args[0]
	}
	content := fmt.Sprintf("#!/bin/sh\nexport GO_WANT_HELPER_PROCESS=1\nexport HELPER_MODE=%s\nexport HELPER_PIDFILE=%q\nexec %q -test.run=^TestHelperProcess$ -- \"$@\"\n", mode, filepath.Join(dir, "pid"), self)
	if err := os.WriteFile(shim, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	return shim
}

func launcherFor(t *testing.T, mode, events, peak string) *Launcher {
	t.Helper()
	l := NewLauncher()
	l.HelperPath = writeHelperShim(t, mode)
	l.Timeout = 5 * time.Second
	root := filepath.Join(t.TempDir(), "cg")
	mustFakeCgroup(t, root, events, peak)
	l.CgroupRoot = root
	return l
}

// listenSocket accepts on a Unix socket so the preflight probe can dial it.
func listenSocket(t *testing.T, sock string) {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
}

// placeholderSocket is a live Unix listener so Run's preflight passes
// when tests use a shim helper instead of a real Docker daemon.
func placeholderSocket(t *testing.T) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "docker.sock")
	listenSocket(t, sock)
	return sock
}

func imageReq(t *testing.T, image string) LaunchRequest {
	t.Helper()
	return LaunchRequest{DockerImage: image, DockerSocket: placeholderSocket(t)}
}

func TestLauncherOK(t *testing.T) {
	res := launcherFor(t, "ok", "oom_kill 0\n", "999").Run(context.Background(), imageReq(t, "alpine:3.20"))
	if res.Status != StatusOK {
		t.Fatalf("status=%s err=%s", res.Status, res.Error)
	}
	if res.Doc == nil || res.Doc.ImageID != "sha256:abc" {
		t.Fatalf("doc=%#v", res.Doc)
	}
	if !res.Limited {
		t.Fatal("expected limited=true with fake cgroup")
	}
}

func TestLauncherFailed(t *testing.T) {
	res := launcherFor(t, "fail", "oom_kill 0\n", "1").Run(context.Background(), imageReq(t, "alpine:3.20"))
	if res.Status != StatusFailed {
		t.Fatalf("status=%s", res.Status)
	}
}

func TestLauncherUnsupported(t *testing.T) {
	res := launcherFor(t, "unsupported", "oom_kill 0\n", "1").Run(context.Background(), imageReq(t, "alpine:3.20"))
	if res.Status != StatusUnsupported {
		t.Fatalf("status=%s", res.Status)
	}
}

func TestLauncherTimeout(t *testing.T) {
	l := launcherFor(t, "timeout", "oom_kill 0\n", "1")
	l.Timeout = 200 * time.Millisecond
	start := time.Now()
	res := l.Run(context.Background(), imageReq(t, "alpine:3.20"))
	if res.Status != StatusTimeout {
		t.Fatalf("status=%s err=%s", res.Status, res.Error)
	}
	if res.Error != "inventory timed out" {
		t.Fatalf("timeout reason = %q", res.Error)
	}
	if strings.Contains(res.Error, "inventory cap") {
		t.Fatalf("timeout must stay distinct from over-cap: %q", res.Error)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("timeout took too long")
	}
}

func TestLauncherOOM(t *testing.T) {
	l := launcherFor(t, "ok", "oom_kill 1\n", "5000")
	l.MemBytes = 64 << 20
	res := l.Run(context.Background(), imageReq(t, "alpine:3.20"))
	if res.Status != StatusOOM {
		t.Fatalf("status=%s err=%s", res.Status, res.Error)
	}
	if res.PeakMemory != 5000 {
		t.Fatalf("peak=%d", res.PeakMemory)
	}
	if !strings.Contains(res.Error, "image over inventory cap") || !strings.Contains(res.Error, "64 MiB") {
		t.Fatalf("oom reason must name the cap: %q", res.Error)
	}
}

func TestLauncherMalformedJSON(t *testing.T) {
	res := launcherFor(t, "malformed", "oom_kill 0\n", "1").Run(context.Background(), imageReq(t, "alpine:3.20"))
	if res.Status != StatusFailed || !strings.Contains(res.Error, "malformed") {
		t.Fatalf("status=%s err=%s", res.Status, res.Error)
	}
}

func TestLauncherTooLargeOutput(t *testing.T) {
	l := launcherFor(t, "toolarge", "oom_kill 0\n", "1")
	l.Timeout = 15 * time.Second
	res := l.Run(context.Background(), imageReq(t, "alpine:3.20"))
	if res.Status != StatusFailed || !res.RawTooLarge {
		t.Fatalf("status=%s rawTooLarge=%v err=%s", res.Status, res.RawTooLarge, res.Error)
	}
}

func TestValidateRejectsShellMeta(t *testing.T) {
	if err := validateImageArg("alpine;rm -rf /"); err == nil {
		t.Fatal("expected error")
	}
	if err := validateRegistryArg("alpine@sha256:deadbeef"); err != nil {
		t.Fatal(err)
	}
	if err := validateRegistryArg("alpine:3.20"); err == nil {
		t.Fatal("expected digest required")
	}
}

func TestLauncherMissingDockerSocket(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "gone.sock")
	l := launcherFor(t, "ok", "oom_kill 0\n", "1")
	res := l.Run(context.Background(), LaunchRequest{
		DockerImage:  "alpine:3.20",
		DockerSocket: missing,
	})
	if res.Status != StatusFailed {
		t.Fatalf("status=%s", res.Status)
	}
	if res.Error != ErrDockerSocketUnavailable {
		t.Fatalf("error = %q, want %q", res.Error, ErrDockerSocketUnavailable)
	}
	if res.Doc != nil {
		t.Fatal("must not return an empty/partial document for a missing socket")
	}
}

func TestBuildArgsPassesConfiguredSocket(t *testing.T) {
	args, err := buildArgs(LaunchRequest{
		DockerImage:  "alpine:3.20",
		DockerSocket: "/run/haetae/inventory.sock",
	})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "--docker-socket" && args[i+1] == "/run/haetae/inventory.sock" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("args = %v, want --docker-socket /run/haetae/inventory.sock", args)
	}
}

func TestBuildArgsRejectsRelativeSocket(t *testing.T) {
	_, err := buildArgs(LaunchRequest{DockerImage: "alpine:3.20", DockerSocket: "relative.sock"})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestBuildArgsSocketAllowlist(t *testing.T) {
	bad := []string{
		"/run/a?.sock",
		"/run/a#.sock",
		"/run/a%.sock",
		`/run/a".sock`,
		`/run/a'.sock`,
		`/run/a\b.sock`,
		"/run/a\x00.sock",
		"/run/a\n.sock",
		"/run/a b.sock",
		"relative.sock",
		"unix:///run/haetae/agent.sock",
		"/run/../etc/docker.sock",
		"..",
		"//run/haetae/agent.sock",
		"/run/haetae/agent.sock\n",
	}
	for _, path := range bad {
		_, err := buildArgs(LaunchRequest{DockerImage: "alpine:3.20", DockerSocket: path})
		if err == nil {
			t.Errorf("socket %q accepted", path)
		}
	}
	args, err := buildArgs(LaunchRequest{DockerImage: "alpine:3.20", DockerSocket: "/run/haetae/agent.sock"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(args, "\n"), "--docker-socket\n/run/haetae/agent.sock") {
		t.Fatalf("args = %v", args)
	}
}

func TestLauncherRejectsStaleSocketFile(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "stale.sock")
	if err := os.WriteFile(sock, []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := launcherFor(t, "ok", "oom_kill 0\n", "1")
	res := l.Run(context.Background(), LaunchRequest{DockerImage: "alpine:3.20", DockerSocket: sock})
	if res.Status != StatusFailed || res.Error != ErrDockerSocketUnavailable {
		t.Fatalf("status=%s err=%q", res.Status, res.Error)
	}
}

func TestLauncherRejectsLeftoverSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "left.sock")
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: sock}); err != nil {
		_ = syscall.Close(fd)
		t.Fatal(err)
	}
	if err := syscall.Listen(fd, 1); err != nil {
		_ = syscall.Close(fd)
		t.Fatal(err)
	}
	if err := syscall.Close(fd); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(sock) })

	l := launcherFor(t, "ok", "oom_kill 0\n", "1")
	res := l.Run(context.Background(), LaunchRequest{DockerImage: "alpine:3.20", DockerSocket: sock})
	if res.Status != StatusFailed || res.Error != ErrDockerSocketUnavailable {
		t.Fatalf("status=%s err=%q", res.Status, res.Error)
	}
}

func TestLauncherRejectsSocketDirectory(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "dir.sock")
	if err := os.Mkdir(sock, 0o755); err != nil {
		t.Fatal(err)
	}
	l := launcherFor(t, "ok", "oom_kill 0\n", "1")
	res := l.Run(context.Background(), LaunchRequest{DockerImage: "alpine:3.20", DockerSocket: sock})
	if res.Status != StatusFailed || res.Error != ErrDockerSocketUnavailable {
		t.Fatalf("status=%s err=%q", res.Status, res.Error)
	}
}

func TestLauncherRegistryIgnoresDeadSocket(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "gone.sock")
	l := launcherFor(t, "ok", "oom_kill 0\n", "1")
	res := l.Run(context.Background(), LaunchRequest{
		Registry:     "alpine@sha256:" + strings.Repeat("ab", 32),
		DockerSocket: missing,
	})
	if res.Error == ErrDockerSocketUnavailable {
		t.Fatal("registry scan must not fail because the docker socket is down")
	}
	if res.Status != StatusOK {
		t.Fatalf("status=%s err=%s", res.Status, res.Error)
	}
}

func TestLauncherPassesSocketToHelper(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "inv.sock")
	listenSocket(t, sock)
	shim := filepath.Join(dir, "haetae-inventory")
	outFile := filepath.Join(dir, "args.txt")
	script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %q\necho '{\"toolVersion\":\"t\",\"imageId\":\"sha256:a\",\"packages\":[],\"startedMs\":1,\"finishedMs\":2}'\n", outFile)
	if err := os.WriteFile(shim, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	l := NewLauncher()
	l.HelperPath = shim
	l.Timeout = 5 * time.Second
	l.CgroupRoot = filepath.Join(dir, "cg")
	mustFakeCgroup(t, l.CgroupRoot, "oom_kill 0\n", "1")
	res := l.Run(context.Background(), LaunchRequest{
		DockerImage:  "alpine:3.20",
		DockerSocket: sock,
	})
	if res.Status != StatusOK {
		t.Fatalf("status=%s err=%s", res.Status, res.Error)
	}
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "--docker-socket\n"+sock+"\n") {
		t.Fatalf("helper args = %q, want --docker-socket %s", raw, sock)
	}
}

func TestParseBytes(t *testing.T) {
	n, err := parseBytes("256m")
	if err != nil || n != 256<<20 {
		t.Fatalf("%d %v", n, err)
	}
	n, err = parseBytes(strconv.Itoa(1000))
	if err != nil || n != 1000 {
		t.Fatalf("%d %v", n, err)
	}
}

// The helper's child must not outlive a timeout: it holds the output pipes,
// and Wait would block until it exits.
func TestLauncherTimeoutKillsChildren(t *testing.T) {
	dir := t.TempDir()
	shim := filepath.Join(dir, "haetae-inventory")
	if err := os.WriteFile(shim, []byte("#!/bin/sh\nsleep 30\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	l := NewLauncher()
	l.HelperPath = shim
	l.Timeout = 500 * time.Millisecond
	l.CgroupRoot = filepath.Join(dir, "cg")
	mustFakeCgroup(t, l.CgroupRoot, "oom_kill 0\n", "1")
	start := time.Now()
	res := l.Run(context.Background(), imageReq(t, "sha256:"+strings.Repeat("c", 64)))
	if res.Status != StatusTimeout {
		t.Fatalf("status=%s err=%s", res.Status, res.Error)
	}
	if d := time.Since(start); d > 6*time.Second {
		t.Fatalf("timeout took %s; a child kept the pipe open", d)
	}
}

func TestRetryLimit(t *testing.T) {
	const mi, gi = uint64(1 << 20), uint64(1 << 30)
	tests := []struct {
		name         string
		first, avail uint64
		wantLimit    uint64
		wantRetry    bool
	}{
		{"doubles 256 MiB", 256 * mi, 4 * gi, 512 * mi, true},
		{"capped at 1 GiB", 768 * mi, 4 * gi, gi, true},
		{"already at the ceiling", gi, 4 * gi, gi, false},
		{"half of MemAvailable is below the first limit", 256 * mi, 400 * mi, 200 * mi, false},
		{"half of MemAvailable between the first limit and double", 256 * mi, 600 * mi, 300 * mi, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := retryLimit(tt.first, tt.avail)
			if got != tt.wantLimit || ok != tt.wantRetry {
				t.Fatalf("limit=%d ok=%v; want limit=%d ok=%v", got, ok, tt.wantLimit, tt.wantRetry)
			}
		})
	}
}

func TestCapRetryHeadroom(t *testing.T) {
	const mi = uint64(1 << 20)
	first := uint64(256 * mi)
	proposed := uint64(512 * mi)
	tests := []struct {
		name               string
		filesOK            bool
		maxRaw, currentRaw string
		want               uint64
		wantOK             bool
	}{
		{"unknown parent", false, "", "", proposed, true},
		{`parent max "max"`, true, "max\n", "0\n", proposed, true},
		{
			"headroom below the first limit",
			true,
			strconv.FormatUint(400*mi, 10),
			strconv.FormatUint(100*mi, 10),
			200 * mi, // 400-100 unused, minus the 100 MiB reserve
			false,
		},
		{
			"headroom between first limit and 2x",
			true,
			strconv.FormatUint(450*mi, 10) + "\n",
			"0\n",
			350 * mi, // 450 unused, minus the 100 MiB reserve
			true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			unused, known := uint64(0), false
			if tt.filesOK {
				unused, known = parentUnused(tt.maxRaw, tt.currentRaw)
			}
			got, ok := capRetryHeadroom(first, proposed, unused, known)
			if got != tt.want || ok != tt.wantOK {
				t.Fatalf("limit=%d ok=%v; want limit=%d ok=%v (unused=%d known=%v)", got, ok, tt.want, tt.wantOK, unused, known)
			}
		})
	}
}

func TestParentHeadroom(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("parent cgroup files are read on linux")
	}
	root := t.TempDir()
	l := NewLauncher()
	l.CgroupRoot = root
	if _, ok := l.parentHeadroom(); ok {
		t.Fatal("missing parent files should be unknown")
	}
	if err := os.WriteFile(filepath.Join(root, "memory.max"), []byte("max\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "memory.current"), []byte("10\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := l.parentHeadroom(); ok {
		t.Fatal(`memory.max "max" should be unknown`)
	}
	const maxB, curB = uint64(800 << 20), uint64(150 << 20)
	if err := os.WriteFile(filepath.Join(root, "memory.max"), []byte(strconv.FormatUint(maxB, 10)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "memory.current"), []byte(strconv.FormatUint(curB, 10)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	unused, ok := l.parentHeadroom()
	if !ok || unused != maxB-curB {
		t.Fatalf("unused=%d ok=%v; want %d", unused, ok, maxB-curB)
	}
}

func TestLauncherNoRetryWhenCgroupSetupFails(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("cgroup setup is implemented on linux")
	}
	dir := t.TempDir()
	root := filepath.Join(dir, "cg")
	calls := filepath.Join(dir, "calls")
	mustFakeCgroup(t, root, "oom_kill 1\n", "1")
	shim := filepath.Join(dir, "haetae-inventory")
	script := fmt.Sprintf("#!/bin/sh\necho start >> %q\nexit 0\n", calls)
	if err := os.WriteFile(shim, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t1 := time.Unix(0, 100)
	t2 := time.Unix(0, 200)
	var n int
	l := NewLauncher()
	l.HelperPath = shim
	l.CgroupRoot = root
	l.Timeout = 5 * time.Second
	l.MemBytes = 256 << 20
	l.memAvailable = func() (uint64, error) { return 4 << 30, nil }
	l.Now = func() time.Time {
		n++
		if n == 1 {
			return t1
		}
		return t2
	}
	blocker := filepath.Join(root, "haetae-inventory-"+strconv.FormatInt(t2.UnixNano(), 10))
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := l.Run(context.Background(), LaunchRequest{DockerImage: "node:22-bookworm"})
	if res.Status != StatusOOM {
		t.Fatalf("status=%s err=%s", res.Status, res.Error)
	}
	if !strings.Contains(res.Error, "256 MiB") {
		t.Fatalf("oom reason must name the first cap: %q", res.Error)
	}
	if got := readCalls(t, calls); len(got) != 1 {
		t.Fatalf("helper calls = %v; want exactly one", got)
	}
}

func TestLauncherNoRetryWhenLeafRemains(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("cgroup teardown is implemented on linux")
	}
	dir := t.TempDir()
	root := filepath.Join(dir, "cg")
	calls := filepath.Join(dir, "calls")
	pidfile := filepath.Join(dir, "pid")
	mustFakeCgroup(t, root, "oom_kill 1\n", "1")
	self, err := exec.LookPath(os.Args[0])
	if err != nil {
		self = os.Args[0]
	}
	shim := filepath.Join(dir, "haetae-inventory")
	script := fmt.Sprintf("#!/bin/sh\nexport GO_WANT_HELPER_PROCESS=1\nexport HELPER_MODE=sticky\nexport HELPER_PIDFILE=%q\nexport HELPER_CALLS=%q\nexport HELPER_CGROOT=%q\nexec %q -test.run=^TestHelperProcess$ -- \"$@\"\n", pidfile, calls, root, self)
	if err := os.WriteFile(shim, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		raw, err := os.ReadFile(pidfile)
		if err != nil {
			return
		}
		for _, field := range strings.Fields(string(raw)) {
			pid, _ := strconv.Atoi(field)
			if pid > 0 {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})
	l := NewLauncher()
	l.HelperPath = shim
	l.CgroupRoot = root
	l.Timeout = 15 * time.Second
	l.MemBytes = 256 << 20
	l.memAvailable = func() (uint64, error) { return 4 << 30, nil }
	res := l.Run(context.Background(), LaunchRequest{DockerImage: "node:22-bookworm"})
	if res.Status != StatusOOM {
		t.Fatalf("status=%s err=%s", res.Status, res.Error)
	}
	if got := readCalls(t, calls); len(got) != 1 {
		t.Fatalf("helper calls = %v; want exactly one", got)
	}
}

// limitShim is a helper that reads the memory.max of the cgroup leaf it runs
// in. It reports oom_kill (exit 137) while memory.max is below threshold, and
// prints a valid document otherwise. Every call appends its limit to calls.
func limitShim(t *testing.T, root, calls string, threshold int64) string {
	t.Helper()
	shim := filepath.Join(filepath.Dir(root), "haetae-inventory")
	content := fmt.Sprintf(`#!/bin/sh
leaf=""
for d in %s/haetae-inventory-*; do leaf="$d"; done
limit=$(cat "$leaf/memory.max")
echo "$limit" >> %s
if [ "$limit" -lt %d ]; then
  echo "oom_kill 1" > "$leaf/memory.events"
  exit 137
fi
echo '{"toolVersion":"t","imageId":"sha256:abc","distro":{"name":"alpine","version":"3.20"},"packages":[],"peakRssBytes":1,"startedMs":1,"finishedMs":2}'
exit 0
`, root, calls, threshold)
	if err := os.WriteFile(shim, []byte(content), 0o755); err != nil { //nolint:gosec // test shim
		t.Fatal(err)
	}
	return shim
}

func retryLauncher(t *testing.T, threshold int64) (*Launcher, string) {
	t.Helper()
	dir := t.TempDir()
	root := filepath.Join(dir, "cg")
	calls := filepath.Join(dir, "calls")
	mustFakeCgroup(t, root, "oom_kill 0\n", "1")
	l := NewLauncher()
	l.HelperPath = limitShim(t, root, calls, threshold)
	l.CgroupRoot = root
	l.Timeout = 5 * time.Second
	l.MemBytes = 256 << 20
	l.memAvailable = func() (uint64, error) { return 4 << 30, nil }
	return l, calls
}

// writeEnvShim is a helper that records the environment it actually receives.
func writeEnvShim(t *testing.T, envFile string) string {
	t.Helper()
	dir := t.TempDir()
	shim := filepath.Join(dir, "haetae-inventory")
	self, err := exec.LookPath(os.Args[0])
	if err != nil {
		self = os.Args[0]
	}
	content := fmt.Sprintf("#!/bin/sh\nexport GO_WANT_HELPER_PROCESS=1\nexport HELPER_MODE=env\nexport HELPER_ENVFILE=%q\nexec %q -test.run=^TestHelperProcess$ -- \"$@\"\n", envFile, self)
	if err := os.WriteFile(shim, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	return shim
}

func helperEnvValue(t *testing.T, path, key string) string {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // test output
	if err != nil {
		t.Fatal(err)
	}
	prefix := key + "="
	var vals []string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, prefix) {
			vals = append(vals, strings.TrimPrefix(line, prefix))
		}
	}
	if len(vals) != 1 {
		t.Fatalf("helper %s count = %d, values %q", key, len(vals), vals)
	}
	return vals[0]
}

func runAndReadTMPDIR(t *testing.T, tempDir string) (dir, mode string) {
	t.Helper()
	envFile := filepath.Join(t.TempDir(), "helper.env")
	l := NewLauncher()
	l.HelperPath = writeEnvShim(t, envFile)
	l.Timeout = 5 * time.Second
	root := filepath.Join(t.TempDir(), "cg")
	mustFakeCgroup(t, root, "oom_kill 0\n", "1")
	l.CgroupRoot = root
	l.TempDir = tempDir
	res := l.Run(context.Background(), imageReq(t, "alpine:3.20"))
	if res.Status != StatusOK {
		t.Fatalf("status=%s err=%s", res.Status, res.Error)
	}
	return helperEnvValue(t, envFile, "TMPDIR"), helperEnvValue(t, envFile, "TMPDIR_MODE")
}

func TestLauncherTempDirOverridesTMPDIR(t *testing.T) {
	t.Setenv("TMPDIR", "/tmp")
	scratch := filepath.Join(t.TempDir(), "scan-tmp")
	foreign := filepath.Join(scratch, "other-dir")
	if err := os.MkdirAll(foreign, 0o700); err != nil {
		t.Fatal(err)
	}
	got, _ := runAndReadTMPDIR(t, scratch)
	if filepath.Dir(got) != scratch || !strings.HasPrefix(filepath.Base(got), "run-") {
		t.Fatalf("helper TMPDIR = %q, want %s/run-*", got, scratch)
	}
	if _, err := os.Stat(got); !os.IsNotExist(err) {
		t.Fatalf("run dir %s after launch: %v, want removed", got, err)
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Fatalf("foreign dir: %v", err)
	}
}

func TestLauncherTempDirMode(t *testing.T) {
	scratch := filepath.Join(t.TempDir(), "scan-tmp")
	got, mode := runAndReadTMPDIR(t, scratch)
	if mode != "700" {
		t.Fatalf("run dir mode = %q, want 700", mode)
	}
	if _, err := os.Stat(got); !os.IsNotExist(err) {
		t.Fatalf("run dir %s after launch: %v, want removed", got, err)
	}
	st, err := os.Stat(scratch)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o700 {
		t.Fatalf("scratch mode = %o, want 0700", st.Mode().Perm())
	}
}

func TestLauncherSweepsStaleScratch(t *testing.T) {
	l := launcherFor(t, "ok", "oom_kill 0\n", "1")
	scratch := filepath.Join(t.TempDir(), "scan-tmp")
	if err := os.MkdirAll(scratch, 0o700); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(scratch, "haetae-inventory-old")
	fresh := filepath.Join(scratch, "haetae-inventory-new")
	other := filepath.Join(scratch, "other-dir")
	oldRun := filepath.Join(scratch, "run-old")
	freshRun := filepath.Join(scratch, "run-new")
	buried := filepath.Join(other, "run-buried")
	for _, d := range []string{old, fresh, other, oldRun, freshRun, buried} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// Non-empty, so only RemoveAll (not Remove) can drop it.
	if err := os.WriteFile(filepath.Join(old, "layer.tar"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldRun, "layer.tar"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	note := filepath.Join(scratch, "run-oldfile")
	if err := os.WriteFile(note, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-2 * time.Hour)
	for _, d := range []string{old, other, oldRun, buried, note} {
		if err := os.Chtimes(d, past, past); err != nil {
			t.Fatal(err)
		}
	}
	l.TempDir = scratch
	res := l.Run(context.Background(), imageReq(t, "alpine:3.20"))
	if res.Status != StatusOK {
		t.Fatalf("status=%s err=%s", res.Status, res.Error)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("stale scratch dir = %v, want removed", err)
	}
	if _, err := os.Stat(oldRun); !os.IsNotExist(err) {
		t.Fatalf("stale run dir = %v, want removed", err)
	}
	// An agent that restarted during a scan leaves a directory of a few seconds.
	if _, err := os.Stat(fresh); !os.IsNotExist(err) {
		t.Fatalf("fresh scratch dir = %v, want removed", err)
	}
	if _, err := os.Stat(freshRun); !os.IsNotExist(err) {
		t.Fatalf("fresh run dir = %v, want removed", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("non-matching dir: %v", err)
	}
	if _, err := os.Stat(buried); err != nil {
		t.Fatalf("nested run dir: %v", err)
	}
	if _, err := os.Stat(note); err != nil {
		t.Fatalf("non-directory run-* entry: %v", err)
	}
}

func TestLauncherSweepKeepsSymlinks(t *testing.T) {
	target := filepath.Join(t.TempDir(), "target")
	inTarget := filepath.Join(target, "run-elsewhere")
	if err := os.MkdirAll(inTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Run("entry", func(t *testing.T) {
		l := &Launcher{TempDir: t.TempDir()}
		link := filepath.Join(l.TempDir, "run-link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		l.sweepStaleScratch()
		for _, p := range []string{link, inTarget} {
			if _, err := os.Lstat(p); err != nil {
				t.Errorf("%s: %v, want kept", p, err)
			}
		}
	})
	t.Run("scratch directory", func(t *testing.T) {
		l := &Launcher{TempDir: filepath.Join(t.TempDir(), "scan-tmp")}
		if err := os.Symlink(target, l.TempDir); err != nil {
			t.Fatal(err)
		}
		l.sweepStaleScratch()
		if _, err := os.Stat(inTarget); err != nil {
			t.Errorf("%v, want kept", err)
		}
	})
}

// waitForRunDir returns the scratch directory a "hold" helper reported.
func waitForRunDir(t *testing.T, helperPath string) string {
	t.Helper()
	file := filepath.Join(filepath.Dir(helperPath), "pid")
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(file); err == nil && len(raw) > 0 {
			return string(raw)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("helper did not start")
	return ""
}

func TestLauncherSweepKeepsDirectoryOfRunningScan(t *testing.T) {
	scratch := t.TempDir()
	first := launcherFor(t, "hold", "oom_kill 0\n", "1")
	first.TempDir = scratch
	first.Timeout = 30 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	req := imageReq(t, "alpine:3.20")
	go func() {
		defer close(done)
		first.Run(ctx, req)
	}()
	defer func() { cancel(); <-done }()
	dir := waitForRunDir(t, first.HelperPath)

	second := launcherFor(t, "ok", "oom_kill 0\n", "1")
	second.TempDir = scratch
	if res := second.Run(context.Background(), imageReq(t, "alpine:3.20")); res.Status != StatusOK {
		t.Fatalf("status=%s err=%s", res.Status, res.Error)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("directory of a running scan: %v, want kept", err)
	}
}

// A helper that outlives its agent keeps its directory; once it is gone, the
// next sweep of the same launcher removes the directory.
func TestLauncherSweepWaitsForSurvivingHelper(t *testing.T) {
	l := &Launcher{TempDir: t.TempDir()}
	dir, lock, err := makeRunDir(l.TempDir)
	if err != nil {
		t.Fatal(err)
	}
	helper := exec.Command("sleep", "30")
	helper.ExtraFiles = []*os.File{lock}
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = helper.Process.Kill() }()
	// The agent is gone: only the helper's copy is left.
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	l.sweepStaleScratch()
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("directory of a surviving helper: %v, want kept", err)
	}
	_ = helper.Process.Kill()
	_ = helper.Wait()
	l.sweepStaleScratch()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("directory after the helper exited: %v, want removed", err)
	}
}

// The helper started by Run holds the lock itself, not only the agent.
func TestLauncherHelperInheritsLock(t *testing.T) {
	l := launcherFor(t, "lockfd", "oom_kill 0\n", "1")
	l.TempDir = t.TempDir()
	if res := l.Run(context.Background(), imageReq(t, "alpine:3.20")); res.Status != StatusOK {
		t.Fatalf("status=%s err=%s", res.Status, res.Error)
	}
}

func TestLauncherSweepRacesWithNewRuns(t *testing.T) {
	l := &Launcher{TempDir: t.TempDir()}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				l.sweepStaleScratch()
			}
		}
	}()
	defer func() { close(stop); <-done }()
	for range 200 {
		dir, lock, err := makeRunDir(l.TempDir)
		if err != nil {
			// Losing every attempt is allowed under this constant sweeping;
			// handing out a removed directory is not.
			continue
		}
		time.Sleep(100 * time.Microsecond)
		if _, err := os.Stat(dir); err != nil {
			t.Fatalf("locked run directory: %v", err)
		}
		_ = lock.Close()
	}
}

func TestLauncherRunDirRemovedAfterFailure(t *testing.T) {
	cases := []struct {
		name   string
		mode   string
		events string
		want   string
	}{
		{name: "failed", mode: "fail", events: "oom_kill 0\n", want: StatusFailed},
		{name: "oom", mode: "ok", events: "oom_kill 1\n", want: StatusOOM},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := launcherFor(t, tc.mode, tc.events, "5000")
			if tc.want == StatusOOM {
				l.MemBytes = 64 << 20
			}
			scratch := filepath.Join(t.TempDir(), "scan-tmp")
			foreign := filepath.Join(scratch, "other-dir")
			if err := os.MkdirAll(foreign, 0o700); err != nil {
				t.Fatal(err)
			}
			l.TempDir = scratch
			res := l.Run(context.Background(), imageReq(t, "alpine:3.20"))
			if res.Status != tc.want {
				t.Fatalf("status=%s err=%s", res.Status, res.Error)
			}
			if res.Doc != nil {
				t.Fatal("failed run returned a document")
			}
			matches, err := filepath.Glob(filepath.Join(scratch, "run-*"))
			if err != nil {
				t.Fatal(err)
			}
			if len(matches) != 0 {
				t.Fatalf("run dirs left after %s: %v", tc.name, matches)
			}
			if _, err := os.Stat(foreign); err != nil {
				t.Fatalf("foreign dir: %v", err)
			}
		})
	}
}

func TestLauncherWithoutTempDirPassesTMPDIR(t *testing.T) {
	t.Setenv("TMPDIR", "/tmp")
	if got, _ := runAndReadTMPDIR(t, ""); got != "/tmp" {
		t.Fatalf("helper TMPDIR = %q, want /tmp", got)
	}
}

func readCalls(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(string(raw))
}

func TestLauncherRetriesOnceAfterOOM(t *testing.T) {
	l, calls := retryLauncher(t, 512<<20)
	res := l.Run(context.Background(), LaunchRequest{DockerImage: "node:22-bookworm"})
	if res.Status != StatusOK {
		t.Fatalf("status=%s err=%s", res.Status, res.Error)
	}
	got := readCalls(t, calls)
	if len(got) != 2 || got[0] != strconv.Itoa(256<<20) || got[1] != strconv.Itoa(512<<20) {
		t.Fatalf("helper limits = %v; want [256 MiB, 512 MiB]", got)
	}
}

func TestLauncherKeepsOOMWhenRetryFails(t *testing.T) {
	l, calls := retryLauncher(t, 1<<40)
	res := l.Run(context.Background(), LaunchRequest{DockerImage: "node:22-bookworm"})
	if res.Status != StatusOOM {
		t.Fatalf("status=%s err=%s", res.Status, res.Error)
	}
	if !strings.Contains(res.Error, "256 MiB") {
		t.Fatalf("oom reason must name the first cap: %q", res.Error)
	}
	if got := readCalls(t, calls); len(got) != 2 {
		t.Fatalf("helper calls = %v; want exactly two", got)
	}
}

func TestLauncherNoRetryWithoutMemInfo(t *testing.T) {
	l, calls := retryLauncher(t, 1<<40)
	l.memAvailable = func() (uint64, error) { return 0, errors.New("no meminfo") }
	res := l.Run(context.Background(), LaunchRequest{DockerImage: "node:22-bookworm"})
	if res.Status != StatusOOM {
		t.Fatalf("status=%s err=%s", res.Status, res.Error)
	}
	if got := readCalls(t, calls); len(got) != 1 {
		t.Fatalf("helper calls = %v; want exactly one", got)
	}
}
