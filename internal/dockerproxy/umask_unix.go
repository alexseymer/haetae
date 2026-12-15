//go:build unix

package dockerproxy

import "syscall"

func setUmask(mask int) int {
	return syscall.Umask(mask)
}
