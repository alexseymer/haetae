package dockerproxy

import (
	"net/http"
	"net/url"
	"strings"
	"unicode"

	"github.com/alexseymer/haetae/internal/dockerallow"
)

// hopByHop headers that must not be forwarded (RFC 7230 §6.1).
var hopByHop = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailers":            true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

func stripHopByHop(h http.Header) {
	// Connection may list additional hop-by-hop headers.
	for _, f := range h["Connection"] {
		for _, name := range strings.Split(f, ",") {
			h.Del(strings.TrimSpace(name))
		}
	}
	for name := range hopByHop {
		h.Del(name)
	}
}

// pathClean reports whether the request path is acceptable: no double slashes,
// no dot segments, no encoded slash/dot smuggling, no control characters, and
// no decoded '?', '#', '\', or NUL (parsing differentials).
func pathClean(u *url.URL) bool {
	if u == nil {
		return false
	}
	escaped := u.RawPath
	if escaped == "" {
		escaped = u.EscapedPath()
	}
	if escaped == "" {
		escaped = u.Path
	}
	if !escapedOK(escaped) {
		return false
	}
	p := u.Path
	if !dockerallow.PathSafe(p) {
		return false
	}
	if strings.Contains(p, "//") || strings.Contains(p, "/./") || strings.Contains(p, "/../") {
		return false
	}
	if strings.HasSuffix(p, "/.") || strings.HasSuffix(p, "/..") {
		return false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f || (r > 0x7f && unicode.IsControl(r)) {
			return false
		}
	}
	return true
}

func escapedOK(escaped string) bool {
	lower := strings.ToLower(escaped)
	if strings.Contains(lower, "%2f") {
		return false
	}
	// Reject %2e and %2e%2e (encoded dot / dot-dot).
	if strings.Contains(lower, "%2e") {
		return false
	}
	// Encoded query/fragment/backslash/NUL/newline that would become unsafe
	// after decode are also refused in the escaped form.
	for _, bad := range []string{"%3f", "%23", "%5c", "%00", "%0a", "%0d"} {
		if strings.Contains(lower, bad) {
			return false
		}
	}
	for i := 0; i < len(escaped); i++ {
		c := escaped[i]
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// wantsUpgrade reports whether the request asks for a protocol upgrade.
func wantsUpgrade(r *http.Request) bool {
	if r.Header.Get("Upgrade") != "" {
		return true
	}
	for _, v := range r.Header.Values("Connection") {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), "upgrade") {
				return true
			}
		}
	}
	return false
}

// upgradeAllowed reports whether this profile rule may perform the requested
// upgrade. Only deploy rules with Upgrade:true and Upgrade values h2c or tcp.
func upgradeAllowed(p dockerallow.Profile, rule dockerallow.Rule, r *http.Request) bool {
	if p.Name != dockerallow.NameDeploy || !rule.Upgrade {
		return false
	}
	up := strings.ToLower(strings.TrimSpace(r.Header.Get("Upgrade")))
	switch up {
	case "h2c", "tcp":
		return true
	default:
		return false
	}
}
