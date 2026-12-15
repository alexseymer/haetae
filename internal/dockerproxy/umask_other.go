//go:build !unix

package dockerproxy

func setUmask(mask int) int {
	return 0
}
