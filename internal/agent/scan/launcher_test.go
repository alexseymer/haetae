package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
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
	case "fail":
		fmt.Fprintln(os.Stderr, "boom")
		os.Exit(1)
	case "unsupported":
		fmt.Fprintln(os.Stderr, "cannot read image")
		os.Exit(2)
	case "toomany":
		fmt.Fprintln(os.Stderr, "too many packages")
		os.Exit(3)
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
