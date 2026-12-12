package dockerapi

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"
)

// AllowedCall is one Docker Engine API request the agent issues through this
// package. Path is the Engine path after /{APIVersion}, with {id} or {name}
// for path placeholders; query strings are not part of the pattern.
type AllowedCall struct {
	Method  string
	Path    string
	Purpose string
}

// AllowedCalls names every Docker Engine API call the agent makes today via
// Client (see dockerapi.go and logs.go). Deploy and ingress talk to Docker
// through the CLI instead; that path is out of this list (threat-model.md).
// Calls outside this list are refused by the HTTP transport filter (H6).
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

// idSegment matches a Docker container id (hex 12–64) or a container name.
// One path segment only: no slash, so path-traversal and %2F smuggling fail.
var idSegment = regexp.MustCompile(`^(?:[0-9a-fA-F]{12,64}|[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127})$`)

// nameSegment is one path segment of an image ref (no slash, no "."/"..").
// An optional content digest suffix @sha256:<64 hex> is allowed (image refs
// only; container {id} uses idSegment, which rejects @).
var nameSegment = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,255}(?:@sha256:[0-9a-fA-F]{64})?$`)

type compiledCall struct {
	method string
	parts  []pathPart
	call   AllowedCall
}

type pathPart struct {
	kind partKind
	lit  string // kindLit only
}

type partKind int

const (
	kindLit partKind = iota
	kindID
	kindName
)

var (
	compileOnce   sync.Once
	compiledCalls []compiledCall
	compileOK     bool
)

func ensureCompiled() {
	compileOnce.Do(func() {
		compiledCalls = make([]compiledCall, 0, len(AllowedCalls))
		for _, c := range AllowedCalls {
			parts, err := parsePathPattern(c.Path)
			if err != nil {
				compileOK = false
				return
			}
			compiledCalls = append(compiledCalls, compiledCall{
				method: c.Method,
				parts:  parts,
				call:   c,
			})
		}
		compileOK = true
	})
}

var errBadPattern = errors.New("dockerapi: bad path pattern")

func parsePathPattern(pattern string) ([]pathPart, error) {
	if pattern == "" || pattern[0] != '/' {
		return nil, errBadPattern
	}
	var parts []pathPart
	rest := pattern
	for rest != "" {
		if rest[0] != '/' {
			return nil, errBadPattern
		}
		rest = rest[1:]
		seg, next := cutSegment(rest)
		rest = next
		switch {
		case seg == "{id}":
			parts = append(parts, pathPart{kind: kindID})
		case seg == "{name}":
			parts = append(parts, pathPart{kind: kindName})
		case strings.Contains(seg, "{"):
			return nil, errBadPattern
		default:
			parts = append(parts, pathPart{kind: kindLit, lit: seg})
		}
	}
	return parts, nil
}

func cutSegment(s string) (seg, rest string) {
	if i := strings.IndexByte(s, '/'); i >= 0 {
		return s[:i], s[i:]
	}
	return s, ""
}

// MatchAllowed reports whether method and path (with or without /{APIVersion}
// and with or without a query string) match an AllowedCalls entry.
// {id} is a single hex id or container-name segment; {name} is one or more
// image-ref segments. Dot segments ("." / "..") never match.
func MatchAllowed(method, path string) (AllowedCall, bool) {
	ensureCompiled()
	if !compileOK {
		return AllowedCall{}, false
	}
	// Method compared exactly (no ToUpper): Docker clients send canonical
	// verbs; a lowercase "get" is refused.
	path = stripAPIVersion(path)
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	for _, c := range compiledCalls {
		if method != c.method {
			continue
		}
		if matchParts(c.parts, path) {
			return c.call, true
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

func matchParts(parts []pathPart, path string) bool {
	if path == "" || path[0] != '/' {
		return false
	}
	rest := path
	for i, p := range parts {
		if rest == "" || rest[0] != '/' {
			return false
		}
		rest = rest[1:]
		seg, next := cutSegment(rest)
		switch p.kind {
		case kindLit:
			if seg != p.lit {
				return false
			}
			rest = next
		case kindID:
			if !idSegment.MatchString(seg) {
				return false
			}
			rest = next
		case kindName:
			return matchName(parts[i+1:], seg, next)
		}
	}
	return rest == ""
}

func matchName(after []pathPart, firstSeg, rest string) bool {
	seg := firstSeg
	tail := rest
	for {
		if seg == "" || seg == "." || seg == ".." || !nameSegment.MatchString(seg) {
			return false
		}
		if len(after) == 0 {
			return tail == ""
		}
		if matchParts(after, tail) {
			return true
		}
		if tail == "" || tail[0] != '/' {
			return false
		}
		tail = tail[1:]
		seg, tail = cutSegment(tail)
	}
}
