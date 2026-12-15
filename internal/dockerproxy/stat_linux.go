//go:build linux

package dockerproxy

import "syscall"

func fileGID(sys any) (int, bool) {
	st, ok := sys.(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Gid), true
}

func fileUID(sys any) (int, bool) {
	st, ok := sys.(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}
