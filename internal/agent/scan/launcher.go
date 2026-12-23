package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	defaultMemBytes  = 256 << 20
	defaultTimeout   = 10 * time.Minute
	defaultPidsMax   = 64
	defaultCPUWeight = 10
	envMem           = "HAETAE_INVENTORY_MEM"
	envTimeout       = "HAETAE_INVENTORY_TIMEOUT"
	envHelper        = "HAETAE_INVENTORY_BIN"
	helperName       = "haetae-inventory"
)

// LaunchRequest is one helper invocation.
type LaunchRequest struct {
	// DockerImage uses --docker-image (local daemon). Mutually exclusive with Registry.
	DockerImage string
	// Registry uses --registry (ref@sha256:...).
	Registry string
	// DockerSocket passed as --docker-socket.
	DockerSocket string
	// ScanID is informational only (not passed to the helper).
	ScanID string
}

// Launcher runs haetae-inventory under a cgroup (or rlimit fallback).
type Launcher struct {
	// HelperPath overrides binary discovery. Empty = beside agent or env.
	HelperPath string
	// CgroupRoot overrides /sys/fs/cgroup for tests (fake hierarchy).
	CgroupRoot string
	// MemBytes overrides HAETAE_INVENTORY_MEM / default 256 MiB.
	MemBytes int64
	// Timeout overrides HAETAE_INVENTORY_TIMEOUT / default 10m.
	Timeout time.Duration
	// PidsMax defaults to 64.
	PidsMax int
	// TempDir is scratch space of the helper; must be on disk, not tmpfs,
	// because tmpfs counts against the cgroup limit. Each run uses its own
	// run-* subdirectory and removes it when the helper has exited.
	TempDir string
	// LookPath is os/exec.LookPath; tests replace it.
	LookPath func(string) (string, error)
	// Now is time.Now; injectable.
	Now func() time.Time
	// memAvailable reads MemAvailable in bytes for the oom retry; tests replace it.
	memAvailable func() (uint64, error)
}

// NewLauncher returns a Launcher with defaults.
func NewLauncher() *Launcher {
	return &Launcher{
		LookPath:     exec.LookPath,
		Now:          time.Now,
		memAvailable: readMemAvailable,
	}
}

func (l *Launcher) memBytes() int64 {
	if l.MemBytes > 0 {
		return l.MemBytes
	}
	if v := os.Getenv(envMem); v != "" {
		if n, err := parseBytes(v); err == nil && n > 0 {
			return n
		}
	}
	return defaultMemBytes
}

func (l *Launcher) timeout() time.Duration {
	if l.Timeout > 0 {
		return l.Timeout
	}
	if v := os.Getenv(envTimeout); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return defaultTimeout
}

func (l *Launcher) helper() (string, error) {
	if l.HelperPath != "" {
		return l.HelperPath, nil
	}
	if v := os.Getenv(envHelper); v != "" {
		return v, nil
	}
	exe, err := os.Executable()
	if err == nil {
		cand := filepath.Join(filepath.Dir(exe), helperName)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand, nil
		}
	}
	if l.LookPath != nil {
		if p, err := l.LookPath(helperName); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("haetae-inventory binary not found")
}

// ErrDockerSocketUnavailable is the scan failure reason when the inventory
// helper's Docker socket is missing. Never report an empty successful scan.
const ErrDockerSocketUnavailable = "scan failed: docker socket unavailable"

// Run starts the helper, classifies the outcome, and returns at most one parsed document.
// An oom kill is retried once at a larger limit (see retryAfterOOM).
func (l *Launcher) Run(ctx context.Context, req LaunchRequest) LaunchResult {
	args, err := buildArgs(req)
	if err != nil {
		return LaunchResult{Status: StatusFailed, Error: clipError(err.Error()), Limited: true}
	}
	// Registry scans never dial Docker. A down socket must not fail them.
	if req.DockerImage != "" {
		sock := req.DockerSocket
		if sock == "" {
			sock = "/var/run/docker.sock"
		}
		if err := probeDockerSocket(ctx, sock); err != nil {
			return LaunchResult{Status: StatusFailed, Error: ErrDockerSocketUnavailable, Limited: true}
		}
	}
	bin, err := l.helper()
	if err != nil {
		return LaunchResult{Status: StatusFailed, Error: clipError(err.Error()), Limited: true}
	}

	mem := l.memBytes()
	first, _, leafGone := l.runOnce(ctx, bin, args, mem, false)
	// A leaf that still holds PIDs is still inside the parent's MemoryMax.
	// Starting the larger retry beside it can push the unit over the limit.
	if first.Status != StatusOOM || !leafGone {
		return first
	}
	return l.retryAfterOOM(ctx, req, bin, args, mem, first)
}

// retryAfterOOM runs the helper once more at the limit from retryLimit,
// capped by parent-cgroup headroom. A retry that does not succeed, or that
// cannot run inside a fresh cgroup leaf, returns the first failure unchanged,
// so the scan still reports "scan failed: oom" with its reason.
func (l *Launcher) retryAfterOOM(ctx context.Context, req LaunchRequest, bin string, args []string, mem int64, first LaunchResult) LaunchResult {
	read := l.memAvailable
	if read == nil {
		read = readMemAvailable
	}
	avail, err := read()
	if err != nil {
		return first
	}
	limit, ok := retryLimit(uint64(mem), avail) //nolint:gosec // G115: configured limit
	if !ok {
		return first
	}
	unused, known := l.parentHeadroom()
	limit, ok = capRetryHeadroom(uint64(mem), limit, unused, known) //nolint:gosec // G115: configured limit
	if !ok {
		return first
	}
	// The retry must not fall back to RLIMIT_AS: that runs outside the leaf
	// and still charges the parent's MemoryMax.
	retry, started, _ := l.runOnce(ctx, bin, args, int64(limit), true) //nolint:gosec // G115: bounded by retryLimit and headroom
	if !started {
		return first
	}
	ref := req.DockerImage
	if ref == "" {
		ref = req.Registry
	}
	slog.Info("inventory retry after oom", "image", ref, "first_limit", mem, "retry_limit", limit, "status", retry.Status)
	if retry.Status != StatusOK {
		return first
	}
	return retry
}

// runOnce runs the helper once under the memory limit mem (bytes).
// requireCgroup refuses the RLIMIT_AS fallback: if the leaf cannot be created
// or memory.max cannot be written, started is false and no process is executed.
// The first attempt passes false and keeps today's fallback. leafGone is false
// when a leaf was left behind (PIDs still present, or the directory remains).
func (l *Launcher) runOnce(ctx context.Context, bin string, args []string, mem int64, requireCgroup bool) (res LaunchResult, started, leafGone bool) {
	timeout := l.timeout()
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var stdout, stderr bytes.Buffer
	env := withEnv(helperEnv(os.Environ()), "GOMEMLIMIT", strconv.FormatInt(mem, 10))
	var extraFiles []*os.File
	if l.TempDir != "" {
		if err := os.MkdirAll(l.TempDir, 0o700); err != nil {
			// Same shape as the setup failures in Run: failed, with a reason,
			// never a clean inventory.
			return LaunchResult{
				Status:  StatusFailed,
				Error:   clipError(fmt.Sprintf("inventory scratch dir: %v", err)),
				Limited: true,
			}, false, true
		}
		l.sweepStaleScratch()
		// One directory per run so an OOM-killed helper cannot leave
		// haetae-inventory-* scratch behind in TempDir.
		runDir, lock, err := makeRunDir(l.TempDir)
		if err != nil {
			return LaunchResult{
				Status:  StatusFailed,
				Error:   clipError(fmt.Sprintf("inventory scratch dir: %v", err)),
				Limited: true,
			}, false, true
		}
		defer func() {
			_ = os.RemoveAll(runDir)
			_ = lock.Close()
		}()
		// The helper inherits the lock, so its directory stays protected
		// even if the agent dies before it.
		extraFiles = []*os.File{lock}
		// Replace any TMPDIR inherited from the agent.
		env = withEnv(env, "TMPDIR", runDir)
	}
	// newCmd is called again if starting inside the cgroup fails, since an
	// exec.Cmd cannot be started twice.
	newCmd := func() *exec.Cmd {
		stdout.Reset()
		stderr.Reset()
		cmd := exec.CommandContext(runCtx, bin, args...) //nolint:gosec // args are validated; no shell
		cmd.Stdout = &limitWriter{buf: &stdout, max: maxHelperOutput + 1}
		cmd.Stderr = &limitWriter{buf: &stderr, max: 64 << 10}
		// Only an allowlist of the agent's environment reaches the helper,
		// which parses untrusted image content; GOMEMLIMIT is replaced.
		cmd.Env = env
		cmd.ExtraFiles = extraFiles
		// New process group so timeout can kill the whole tree.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		// On timeout kill the whole group, not just the helper: a surviving
		// child keeps the output pipes open and would block Wait for as long
		// as it lives. WaitDelay bounds that wait regardless.
		cmd.Cancel = func() error {
			if cmd.Process == nil || cmd.Process.Pid <= 0 {
				return nil // kill(0, ...) would signal the agent's own group
			}
			if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
				return cmd.Process.Kill()
			}
			return nil
		}
		cmd.WaitDelay = 2 * time.Second
		return cmd
	}

	// leafGone is a named result so teardown, which runs as a defer, can
	// overwrite it after the return values are chosen.
	leafGone = true
	finish := func(r LaunchResult) (LaunchResult, bool, bool) {
		return r, started, leafGone
	}

	cgroupPath, limited, cgroupErr := l.setupCgroup(mem)
	if cgroupErr != nil {
		if requireCgroup {
			return LaunchResult{}, false, true
		}
		cgroupPath = ""
		limited = false
	}
	if cgroupPath != "" {
		defer func() {
			leafGone = l.teardownCgroup(cgroupPath)
		}()
	}

	startedAt := l.now()
	// Reaching startInCgroup means this attempt did exec (or tried to). A
	// requireCgroup setup failure returned above and never gets here.
	started = true
	cmd, err := l.startInCgroup(newCmd, cgroupPath, mem)
	if err != nil {
		return finish(LaunchResult{
			Status:  StatusFailed,
			Error:   clipError(fmt.Sprintf("start helper: %v", err)),
			Limited: limited,
		})
	}
	waitErr := cmd.Wait()
	finished := l.now()
	_ = startedAt
	_ = finished

	oom := false
	var peak int64
	if cgroupPath != "" {
		oom = readOOMKill(cgroupPath)
		peak = readMemoryPeak(cgroupPath)
	}

	if runCtx.Err() == context.DeadlineExceeded || errors.Is(waitErr, context.DeadlineExceeded) {
		killProcessGroup(cmd)
		return finish(LaunchResult{
			Status:  StatusTimeout,
			Error:   "inventory timed out",
			Limited: limited,
		})
	}
	if oom {
		cap := mem
		return finish(LaunchResult{
			Status:     StatusOOM,
			Error:      clipError(fmt.Sprintf("image over inventory cap (%s)", formatMemCap(cap))),
			Limited:    limited,
			PeakMemory: peak,
		})
	}

	out := stdout.Bytes()
	if len(out) > maxHelperOutput {
		return finish(LaunchResult{
			Status:      StatusFailed,
			Error:       "inventory output too large",
			Limited:     limited,
			RawTooLarge: true,
			PeakMemory:  peak,
		})
	}

	exitCode := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			return finish(LaunchResult{
				Status:     StatusFailed,
				Error:      clipError(fmt.Sprintf("helper: %v; %s", waitErr, stderr.String())),
				Limited:    limited,
				PeakMemory: peak,
			})
		}
	}

	switch exitCode {
	case 0:
		doc, err := parseHelperJSON(out)
		if err != nil {
			return finish(LaunchResult{
				Status:     StatusFailed,
				Error:      clipError("malformed inventory JSON: " + err.Error()),
				Limited:    limited,
				PeakMemory: peak,
			})
		}
		if !limited {
			doc.ToolVersion = appendLimitedFalse(doc.ToolVersion)
		}
		if peak == 0 {
			peak = doc.PeakRSSBytes
		}
		return finish(LaunchResult{Status: StatusOK, Doc: doc, Limited: limited, PeakMemory: peak})
	case 2:
		return finish(LaunchResult{
			Status:     StatusUnsupported,
			Error:      clipError(firstLine(stderr.String(), "unsupported image")),
			Limited:    limited,
			PeakMemory: peak,
		})
	case 3:
		return finish(LaunchResult{
			Status:     StatusFailed,
			Error:      clipError(firstLine(stderr.String(), "too many packages")),
			Limited:    limited,
			PeakMemory: peak,
		})
	default:
		msg := firstLine(stderr.String(), fmt.Sprintf("inventory exit %d", exitCode))
		if cgroupErr != nil && !limited {
			msg = msg + " (cgroup: " + cgroupErr.Error() + ")"
		}
		return finish(LaunchResult{
			Status:     StatusFailed,
			Error:      clipError(msg),
			Limited:    limited,
			PeakMemory: peak,
		})
	}
}

func (l *Launcher) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// makeRunDir creates a run-* directory (mode 0700) in root and locks it. The
// lock lasts until every copy of the returned file is closed, including the
// one the helper inherits. A sweep can take the new directory before it is
// locked; then another one is made.
func makeRunDir(root string) (string, *os.File, error) {
	var lastErr error
	for range 5 {
		dir, err := os.MkdirTemp(root, "run-*")
		if err != nil {
			return "", nil, err
		}
		f, err := openScratchDir(dir)
		if err != nil {
			lastErr = err
			_ = os.RemoveAll(dir)
			continue
		}
		// Where the filesystem has no flock, the sweep cannot lock either and
		// removes nothing, so the run may go on without a lock.
		if err := lockScratchDir(f); errors.Is(err, syscall.EWOULDBLOCK) {
			lastErr = err
			_ = f.Close()
			_ = os.RemoveAll(dir)
			continue
		}
		// A sweep may have removed the directory between open and lock.
		if _, err := os.Lstat(dir); err != nil {
			lastErr = err
			_ = f.Close()
			continue
		}
		return dir, f, nil
	}
	return "", nil, fmt.Errorf("lock run directory: %w", lastErr)
}

// openScratchDir opens a directory; it fails for a symlink or any other file.
func openScratchDir(dir string) (*os.File, error) {
	return os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0) //nolint:gosec // G304: direct child of the scratch directory
}

// lockScratchDir takes the exclusive lock without waiting for it.
func lockScratchDir(f *os.File) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) //nolint:gosec // G115: a file descriptor fits in int
		if !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

// sweepStaleScratch removes direct child directories of TempDir named
// haetae-inventory-* or run-* that nobody has locked. A run holds the lock of
// its directory and so does its helper, so a directory in use is kept, also
// when it belongs to another agent or to a helper that outlived its agent.
// Age says nothing: an agent that restarts during a scan leaves a directory
// that is only seconds old and can hold gigabytes. Symlinks are not followed,
// and nothing is removed if TempDir itself is one. Best effort: errors are
// ignored, and the next run tries again.
func (l *Launcher) sweepStaleScratch() {
	root := filepath.Clean(l.TempDir)
	if st, err := os.Lstat(root); err != nil || !st.IsDir() {
		return
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "haetae-inventory-") && !strings.HasPrefix(e.Name(), "run-") {
			continue
		}
		dir := filepath.Join(root, e.Name())
		f, err := openScratchDir(dir)
		if err != nil {
			continue
		}
		if lockScratchDir(f) == nil {
			_ = os.RemoveAll(dir)
		}
		_ = f.Close()
	}
}

func buildArgs(req LaunchRequest) ([]string, error) {
	var args []string
	switch {
	case req.DockerImage != "" && req.Registry == "":
		if err := validateImageArg(req.DockerImage); err != nil {
			return nil, err
		}
		args = append(args, "--docker-image", req.DockerImage)
	case req.Registry != "" && req.DockerImage == "":
		if err := validateRegistryArg(req.Registry); err != nil {
			return nil, err
		}
		args = append(args, "--registry", req.Registry)
	default:
		return nil, fmt.Errorf("exactly one of DockerImage or Registry is required")
	}
	sock := req.DockerSocket
	if sock == "" {
		sock = "/var/run/docker.sock"
	}
	if err := validateDockerSocketPath(sock); err != nil {
		return nil, err
	}
	args = append(args, "--docker-socket", sock, "--out", "-")
	return args, nil
}

// socketPathPattern matches the agent flag allowlist: a clean absolute path
// of letters, digits, and . _ / - only.
// \z, not $: Go's $ also matches before a trailing newline.
var socketPathPattern = regexp.MustCompile(`^/[A-Za-z0-9._/-]+\z`)

const dockerSocketProbeTimeout = 2 * time.Second

// probeDockerSocket accepts only a live Unix socket. A regular file, a
// directory, or a leftover socket node whose listener is gone all fail with
// the typed scan status (the caller maps any error to that status).
func probeDockerSocket(ctx context.Context, sock string) error {
	fi, err := os.Stat(sock)
	if err != nil || fi.Mode()&os.ModeSocket == 0 {
		return errors.New("docker socket unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, dockerSocketProbeTimeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", sock)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

func validateDockerSocketPath(sock string) error {
	if sock == "" || !socketPathPattern.MatchString(sock) || !filepath.IsAbs(sock) || filepath.Clean(sock) != sock {
		return fmt.Errorf("invalid docker socket path")
	}
	return nil
}

func firstLine(s, fallback string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback
	}
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	pgid, err := syscall.Getpgid(cmd.Process.Pid)
	if err == nil && pgid > 0 {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		return
	}
	_ = cmd.Process.Kill()
}

// withEnv returns env with key=value, removing any prior entries for key.
var helperEnvKeys = []string{
	"PATH", "HOME", "TMPDIR", "LANG", "TZ",
	"DOCKER_HOST", "DOCKER_API_VERSION", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY",
	"SSL_CERT_FILE", "SSL_CERT_DIR", "XDG_RUNTIME_DIR", // rootless Docker socket discovery
	"HAETAE_INVENTORY_TEST", // test-only switch checked by the helper itself
}

func helperEnv(env []string) []string {
	out := make([]string, 0, len(helperEnvKeys))
	for _, e := range env {
		k, _, _ := strings.Cut(e, "=")
		if slices.Contains(helperEnvKeys, k) {
			out = append(out, e)
		}
	}
	return out
}

func withEnv(env []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	for _, e := range env {
		if strings.HasPrefix(e, prefix) {
			continue
		}
		out = append(out, e)
	}
	return append(out, prefix+value)
}

func parseBytes(v string) (int64, error) {
	v = strings.TrimSpace(strings.ToLower(v))
	mult := int64(1)
	switch {
	case strings.HasSuffix(v, "gi") || strings.HasSuffix(v, "g"):
		mult = 1 << 30
		v = strings.TrimSuffix(strings.TrimSuffix(v, "gi"), "g")
	case strings.HasSuffix(v, "mi") || strings.HasSuffix(v, "m"):
		mult = 1 << 20
		v = strings.TrimSuffix(strings.TrimSuffix(v, "mi"), "m")
	case strings.HasSuffix(v, "ki") || strings.HasSuffix(v, "k"):
		mult = 1 << 10
		v = strings.TrimSuffix(strings.TrimSuffix(v, "ki"), "k")
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return 0, err
	}
	return n * mult, nil
}

// formatMemCap renders the inventory memory cap for scan failure reasons.
func formatMemCap(n int64) string {
	if n <= 0 {
		return "0 B"
	}
	switch {
	case n%(1<<30) == 0:
		return fmt.Sprintf("%d GiB", n>>30)
	case n%(1<<20) == 0:
		return fmt.Sprintf("%d MiB", n>>20)
	case n%(1<<10) == 0:
		return fmt.Sprintf("%d KiB", n>>10)
	default:
		return fmt.Sprintf("%d B", n)
	}
}

// retryCeiling is the largest limit the oom retry may use.
const retryCeiling = 1 << 30

// parentRetryReserve is left free under the parent cgroup's memory.max when
// sizing an oom retry. That limit also covers the agent and the page cache
// the killed helper left behind; 100 MiB is the agent reserve.
const parentRetryReserve = 100 << 20

// retryLimit returns the limit for the one retry after an oom kill: twice
// first, at most retryCeiling and at most half of memAvailable. ok is false
// when that is not above first.
func retryLimit(first, memAvailable uint64) (limit uint64, ok bool) {
	limit = min(2*first, retryCeiling, memAvailable/2)
	return limit, limit > first
}

// capRetryHeadroom applies the parent cgroup's unused memory to a proposed
// retry limit. known is false when that figure is unknown (the parent files
// could not be read, or memory.max is "max"); the proposal is then unchanged.
// Otherwise the limit is at most unused-parentRetryReserve. ok is false when
// the result is not greater than first, and the caller skips the retry.
func capRetryHeadroom(first, proposed, unused uint64, known bool) (limit uint64, ok bool) {
	if !known {
		return proposed, proposed > first
	}
	var room uint64
	if unused > parentRetryReserve {
		room = unused - parentRetryReserve
	}
	limit = min(proposed, room)
	return limit, limit > first
}

// parentUnused parses memory.max and memory.current. The literal "max" means
// the parent has no limit (unknown). A parse failure is unknown too. Otherwise
// it returns how many bytes are still under the parent limit (zero when
// current is already at or past max).
func parentUnused(maxRaw, currentRaw string) (unused uint64, known bool) {
	maxText := strings.TrimSpace(maxRaw)
	if maxText == "" || maxText == "max" {
		return 0, false
	}
	parentMax, err := strconv.ParseUint(maxText, 10, 64)
	if err != nil {
		return 0, false
	}
	current, err := strconv.ParseUint(strings.TrimSpace(currentRaw), 10, 64)
	if err != nil {
		return 0, false
	}
	if current >= parentMax {
		return 0, true
	}
	return parentMax - current, true
}

// readMemAvailable returns MemAvailable from /proc/meminfo in bytes.
func readMemAvailable() (uint64, error) {
	raw, err := os.ReadFile("/proc/meminfo") //nolint:gosec // G304: fixed kernel file
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "MemAvailable:" {
			kb, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				return 0, err
			}
			return kb << 10, nil
		}
	}
	return 0, errors.New("MemAvailable not in /proc/meminfo")
}

// limitWriter stops after max bytes (keeps writing discarded).
type limitWriter struct {
	buf *bytes.Buffer
	max int
	n   int
}

func (w *limitWriter) Write(p []byte) (int, error) {
	remain := w.max - w.n
	if remain <= 0 {
		w.n += len(p)
		return len(p), nil
	}
	if len(p) > remain {
		_, _ = w.buf.Write(p[:remain])
		w.n += len(p)
		return len(p), nil
	}
	n, err := w.buf.Write(p)
	w.n += n
	return n, err
}

var _ io.Writer = (*limitWriter)(nil)
