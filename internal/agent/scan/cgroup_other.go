//go:build !linux

package scan

import (
	"fmt"
	"os/exec"
)

func (l *Launcher) setupCgroup(int64) (string, bool, error) {
	return "", false, fmt.Errorf("cgroup v2 not available")
}

func (l *Launcher) teardownCgroup(string) bool { return true }

// parentHeadroom reports the parent limit as unknown on systems without
// cgroup v2, so the oom retry is not capped from a parent memory.max.
func (l *Launcher) parentHeadroom() (uint64, bool) { return 0, false }

func (l *Launcher) startInCgroup(newCmd func() *exec.Cmd, _ string, _ int64) (*exec.Cmd, error) {
	cmd := newCmd()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}

func readOOMKill(string) bool     { return false }
func readMemoryPeak(string) int64 { return 0 }
