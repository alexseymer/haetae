// Package emailaddr checks the email addresses Haetae accepts for accounts.
// The API and the haetae-server command use the same rules.
package emailaddr

import (
	"net/mail"
	"strings"
)

// maxLen is the longest address accepted, in bytes (RFC 5321).
const maxLen = 254

// Normalize trims s and accepts it only if it is one plain address of
// reasonable length: no display name, and the same string after trimming. It
// returns the address lower-cased and true, or "" and false.
func Normalize(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) == 0 || len(s) > maxLen {
		return "", false
	}
	addr, err := mail.ParseAddress(s)
	if err != nil || addr.Address != s || addr.Name != "" {
		return "", false
	}
	return strings.ToLower(addr.Address), true
}
