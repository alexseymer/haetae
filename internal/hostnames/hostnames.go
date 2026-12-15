// Package hostnames holds the rule for the names a Host can have. The API and
// the command line both use it, so they refuse the same names.
package hostnames

import "regexp"

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// Valid reports whether name may be used as a Host name: letters, digits,
// ".", "_" or "-", starting with a letter or digit, at most 63 characters.
func Valid(name string) bool {
	return nameRE.MatchString(name)
}
