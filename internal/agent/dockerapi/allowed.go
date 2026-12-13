package dockerapi

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
)

// AllowedCall is one Docker Engine API request the agent issues through this
// package. Path is the Engine path after /{APIVersion}, with {id} or {name}
// for a single path segment; query strings are not part of the pattern.
type AllowedCall struct {
	Method  string
	Path    string
	Purpose string
}

// AllowedCalls names every Docker Engine API call the agent makes today via
// Client (see dockerapi.go and logs.go). Deploy and ingress talk to Docker
// through the CLI instead; that path is out of this list (threat-model.md).
// H6 will refuse anything outside this list.
var AllowedCalls = []AllowedCall{
	{Method: http.MethodGet, Path: "/version", Purpose: "daemon reachability and API version"},
	{Method: http.MethodGet, Path: "/containers/json", Purpose: "list containers for state, scans, security, conntrack"},
	{Method: http.MethodGet, Path: "/containers/{id}/json", Purpose: "inspect one container (state, logs tty, misconfigs)"},
	{Method: http.MethodGet, Path: "/containers/{id}/stats", Purpose: "one-shot CPU/memory/IO sample"},
	{Method: http.MethodGet, Path: "/containers/{id}/logs", Purpose: "follow container stdout/stderr"},
	{Method: http.MethodPost, Path: "/containers/{id}/restart", Purpose: "operator restart_container action"},
	{Method: http.MethodGet, Path: "/images/{name}/json", Purpose: "image digests for update checks"},
	{Method: http.MethodPost, Path: "/images/create", Purpose: "pull an image by ref (PullImage command)"},
	{Method: http.MethodGet, Path: "/networks", Purpose: "list networks for conntrack inventory"},
	{Method: http.MethodGet, Path: "/events", Purpose: "stream container/network lifecycle events"},
}

// MatchAllowed reports whether method and path (with or without /{APIVersion}
// and with or without a query string) match an AllowedCalls entry.
func MatchAllowed(method, path string) (AllowedCall, bool) {
	method = strings.ToUpper(method)
	path = stripAPIVersion(path)
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	for _, c := range AllowedCalls {
		if method != c.Method {
			continue
		}
		if matchPathPattern(c.Path, path) {
			return c, true
		}
	}
	return AllowedCall{}, false
}

func stripAPIVersion(path string) string {
	prefix := "/" + APIVersion
	if path == prefix {
		return "/"
	}
	if strings.HasPrefix(path, prefix+"/") {
		return path[len(prefix):]
	}
	return path
}

func matchPathPattern(pattern, path string) bool {
	if !strings.Contains(pattern, "{") {
		return pattern == path
	}
	re, err := pathPatternRegexp(pattern)
	if err != nil {
		return false
	}
	return re.MatchString(path)
}

func pathPatternRegexp(pattern string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteByte('^')
	for len(pattern) > 0 {
		if i := strings.IndexByte(pattern, '{'); i >= 0 {
			b.WriteString(regexp.QuoteMeta(pattern[:i]))
			pattern = pattern[i:]
			j := strings.IndexByte(pattern, '}')
			if j < 0 {
				return nil, errBadPattern
			}
			// {name} may include slashes after URL-unescape; {id} is usually
			// one segment. ".+" is correct for both under a full-path anchor.
			b.WriteString(`.+`)
			pattern = pattern[j+1:]
			continue
		}
		b.WriteString(regexp.QuoteMeta(pattern))
		break
	}
	b.WriteByte('$')
	return regexp.Compile(b.String())
}

var errBadPattern = errors.New("dockerapi: bad path pattern")
