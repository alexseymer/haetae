//go:build !linux

package dockerproxy

func fileGID(sys any) (int, bool) {
	return 0, false
}

func fileUID(sys any) (int, bool) {
	return 0, false
}
