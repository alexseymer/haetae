//go:build linux

package scan

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

func (l *Launcher) cgroupBase() string {
	if l.CgroupRoot != "" {
		return l.CgroupRoot
	}
	return "/sys/fs/cgroup"
}

// cgroupParent is the directory setupCgroup creates helper leaves in.
func (l *Launcher) cgroupParent() (string, error) {
	base := l.cgroupBase()
	if l.CgroupRoot != "" {
		// Tests inject a writable fake hierarchy; use it as the parent.
		if err := os.MkdirAll(base, 0o755); err != nil { //nolint:gosec // G301: cgroup dirs are 0755
			return "", err
		}
		return base, nil
	}
	return delegatedParent(base)
}

// parentHeadroom returns memory.max-memory.current for cgroupParent.
// ok is false when memory.max is the literal "max" or either file cannot
// be read or parsed, so the caller does not cap the retry.
func (l *Launcher) parentHeadroom() (uint64, bool) {
	parent, err := l.cgroupParent()
	if err != nil {
		return 0, false
	}
	maxRaw, err := os.ReadFile(filepath.Join(parent, "memory.max")) //nolint:gosec // G304: parent cgroup file
	if err != nil {
		return 0, false
	}
	curRaw, err := os.ReadFile(filepath.Join(parent, "memory.current")) //nolint:gosec // G304: parent cgroup file
	if err != nil {
		return 0, false
	}
	return parentUnused(string(maxRaw), string(curRaw))
}

// setupCgroup creates a leaf under the agent's cgroup. limited=false when
// falling back to rlimits only.
func (l *Launcher) setupCgroup(mem int64) (path string, limited bool, err error) {
	parent, err := l.cgroupParent()
	if err != nil {
		return "", false, err
	}
	id := strconv.FormatInt(l.now().UnixNano(), 10)
	path = filepath.Join(parent, "haetae-inventory-"+id)
	if err := os.Mkdir(path, 0o755); err != nil { //nolint:gosec // G301: kernel cgroup leaf mode
		return "", false, err
	}
	writes := []struct {
		name, val string
		required  bool
	}{
		{"memory.max", strconv.FormatInt(mem, 10), true},
		{"pids.max", strconv.Itoa(pidsMax(l)), true},
		{"memory.swap.max", "0", false}, // absent without swap accounting
		{"cpu.weight", strconv.Itoa(defaultCPUWeight), false},
	}
	for _, w := range writes {
		err := os.WriteFile(filepath.Join(path, w.name), []byte(w.val), 0o644) //nolint:gosec // G306: cgroup attribute files
		if err != nil && w.required {
			_ = os.Remove(path)
			return "", false, fmt.Errorf("write %s: %w", w.name, err)
		}
	}
	if l.CgroupRoot != "" {
		for _, name := range []string{"memory.events", "memory.peak", "cgroup.procs"} {
			src := filepath.Join(parent, name)
			if raw, err := os.ReadFile(src); err == nil { //nolint:gosec // G304: test fake cgroup
				_ = os.WriteFile(filepath.Join(path, name), raw, 0o644) //nolint:gosec // G306: test fake cgroup
			}
		}
	}
	return path, true, nil
}

func pidsMax(l *Launcher) int {
	if l.PidsMax > 0 {
		return l.PidsMax
	}
	return defaultPidsMax
}

// teardownCgroup kills leftover processes and removes the leaf. It reports
// whether the leaf is really gone: no PIDs remain and the directory was
// removed. A leaf that still holds PIDs after 5s is left in place so the
// caller can refuse to start another helper beside it.
func (l *Launcher) teardownCgroup(path string) bool {
	if path == "" {
		return true
	}
	// Kill whatever is left in the leaf. Never migrate it to the parent: that
	// would let a stray helper process run on outside the memory limit.
	if err := os.WriteFile(filepath.Join(path, "cgroup.kill"), []byte("1"), 0o644); err != nil { //nolint:gosec // G306: cgroup.kill
		for _, pid := range livePids(path) { // kernels before 5.14 have no cgroup.kill
			_ = unix.Kill(pid, unix.SIGKILL)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(livePids(path)) > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if len(livePids(path)) > 0 {
		return false
	}
	err := os.Remove(path)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return true
	}
	// A real cgroup leaf disappears with one rmdir. The test double is an
	// ordinary directory of plain files, so remove those too. CgroupRoot is
	// set only by tests; never RemoveAll a real cgroup.
	if l.CgroupRoot == "" {
		return false
	}
	if err := os.RemoveAll(path); err != nil {
		return false
	}
	_, statErr := os.Stat(path)
	return errors.Is(statErr, os.ErrNotExist)
}

func livePids(cgroupPath string) []int {
	raw, err := os.ReadFile(filepath.Join(cgroupPath, "cgroup.procs")) //nolint:gosec // G304: path we created
	if err != nil {
		return nil
	}
	var out []int
	for _, line := range strings.Split(string(raw), "\n") {
		pid, err := strconv.Atoi(strings.TrimSpace(line))
		if err != nil || pid <= 0 {
			continue
		}
		// EPERM still means the process exists (it changed credentials).
		if err := unix.Kill(pid, 0); err == nil || errors.Is(err, unix.EPERM) {
			out = append(out, pid)
		}
	}
	return out
}

func (l *Launcher) startInCgroup(newCmd func() *exec.Cmd, cgroupPath string, mem int64) (*exec.Cmd, error) {
	cmd := newCmd()
	if cgroupPath != "" {
		// Start the helper directly inside the leaf (clone3 CLONE_INTO_CGROUP,
		// Linux 5.7+) so it never runs outside the limits.
		if fd, err := unix.Open(cgroupPath, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0); err == nil {
			cmd.SysProcAttr.UseCgroupFD = true
			cmd.SysProcAttr.CgroupFD = fd
			err = cmd.Start()
			_ = unix.Close(fd)
			if err == nil {
				return cmd, nil
			}
			// Older kernel or not a cgroup directory (test fakes): fall back
			// to moving the process right after start.
			cmd = newCmd()
		}
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	if cgroupPath == "" {
		// RLIMIT_AS caps virtual address space (including mmap), not RSS.
		// Syft+cgo needs far more VA than peak RSS (1 GiB AS fails on
		// alpine; 2 GiB works), so allow 8× GOMEMLIMIT while the heap
		// soft-cap stays at memBytes via GOMEMLIMIT.
		limit := uint64(mem) //nolint:gosec // G115: configured limit
		as := limit * 8
		if as < limit {
			as = limit
		}
		lim := unix.Rlimit{Cur: as, Max: as}
		if err := unix.Prlimit(cmd.Process.Pid, unix.RLIMIT_AS, &lim, nil); err != nil {
			// Best-effort: GOMEMLIMIT is still set on the child.
			_ = err
		}
		return cmd, nil
	}
	pid := strconv.Itoa(cmd.Process.Pid)
	if err := os.WriteFile(filepath.Join(cgroupPath, "cgroup.procs"), []byte(pid), 0o644); err != nil { //nolint:gosec // G306: cgroup.procs
		killProcessGroup(cmd)
		_ = cmd.Wait()
		return nil, fmt.Errorf("cgroup.procs: %w", err)
	}
	return cmd, nil
}

func agentCgroupDir(base string) (string, error) {
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", err
	}
	rel := ""
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "0::") {
			rel = strings.TrimPrefix(line, "0::")
			break
		}
	}
	if rel == "" {
		return "", fmt.Errorf("no cgroup v2 path in /proc/self/cgroup")
	}
	dir := filepath.Join(base, filepath.Clean("/"+rel))
	if _, err := os.Stat(filepath.Join(dir, "cgroup.procs")); err != nil { //nolint:gosec // G703: cleaned path under /sys/fs/cgroup
		return "", err
	}
	probe := filepath.Join(dir, ".haetae-probe")
	if err := os.Mkdir(probe, 0o755); err != nil { //nolint:gosec // G301: cgroup dir mode
		return "", err
	}
	_ = os.Remove(probe) //nolint:gosec // G703: probe under cleaned cgroup path
	return dir, nil
}

func readOOMKill(cgroupPath string) bool {
	raw, err := os.ReadFile(filepath.Join(cgroupPath, "memory.events")) //nolint:gosec
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "oom_kill" {
			n, _ := strconv.Atoi(fields[1])
			return n > 0
		}
	}
	return false
}

func readMemoryPeak(cgroupPath string) int64 {
	raw, err := os.ReadFile(filepath.Join(cgroupPath, "memory.peak")) //nolint:gosec
	if err != nil {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

var delegateMu sync.Mutex

// agentLeaf holds the agent's own process once it has delegated its cgroup.
const agentLeaf = "haetae-agent-self"

// delegatedParent returns the agent's service cgroup with the memory and
// pids controllers enabled for children. cgroup v2 only lets a cgroup
// without processes hand controllers down, so the agent first moves itself
// into the "agent" leaf; inventory leaves become its siblings. The systemd
// unit sets Delegate=yes so this subtree belongs to the agent user.
func delegatedParent(base string) (string, error) {
	delegateMu.Lock() // concurrent scans must not race on cgroup.procs / subtree_control
	defer delegateMu.Unlock()
	dir, err := agentCgroupDir(base)
	if err != nil {
		return "", err
	}
	if filepath.Clean(dir) == filepath.Clean(base) {
		return dir, nil // root cgroup: no internal-process rule
	}
	if filepath.Base(dir) == agentLeaf {
		dir = filepath.Dir(dir)
	} else {
		leaf := filepath.Join(dir, agentLeaf)
		if err := os.Mkdir(leaf, 0o755); err != nil && !os.IsExist(err) { //nolint:gosec // G301: cgroup dir mode
			return "", err
		}
		if err := os.WriteFile(filepath.Join(leaf, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil { //nolint:gosec // G306: cgroup.procs
			return "", fmt.Errorf("move agent into %s: %w", agentLeaf, err)
		}
	}
	if err := enableControllers(dir); err != nil {
		return "", err
	}
	// The unit's MemoryMax now covers agent plus helper; keep the agent's own
	// budget on its leaf (best effort: the unit limit still applies).
	leaf := filepath.Join(dir, agentLeaf)
	_ = os.WriteFile(filepath.Join(leaf, "memory.high"), []byte(strconv.Itoa(agentMemHigh)), 0o644) //nolint:gosec // G306: cgroup attribute
	_ = os.WriteFile(filepath.Join(leaf, "memory.max"), []byte(strconv.Itoa(agentMemMax)), 0o644)   //nolint:gosec // G306: cgroup attribute
	return dir, nil
}

const (
	agentMemHigh = 60 << 20
	agentMemMax  = 100 << 20
)

func enableControllers(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "cgroup.subtree_control")) //nolint:gosec // G304: own cgroup
	if err != nil {
		return err
	}
	have := strings.Fields(string(raw))
	var add []string
	for _, c := range []string{"memory", "pids"} {
		if !slices.Contains(have, c) {
			add = append(add, "+"+c)
		}
	}
	if len(add) > 0 {
		if err := os.WriteFile(filepath.Join(dir, "cgroup.subtree_control"), []byte(strings.Join(add, " ")), 0o644); err != nil { //nolint:gosec // G306: cgroup control file
			return fmt.Errorf("enable %s: %w", strings.Join(add, " "), err)
		}
	}
	if !slices.Contains(have, "cpu") {
		_ = os.WriteFile(filepath.Join(dir, "cgroup.subtree_control"), []byte("+cpu"), 0o644) //nolint:gosec // G306: optional controller
	}
	return nil
}
