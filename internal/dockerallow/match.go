package dockerallow

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

// idSegment matches a Docker container/network id (hex 12–64) or a name.
// One path segment only: no slash, so path-traversal and %2F smuggling fail.
var idSegment = regexp.MustCompile(`^(?:[0-9a-fA-F]{12,64}|[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127})$`)

// nameSegment is one path segment of an image ref (no slash, no "."/"..").
// An optional content digest suffix @sha256:<64 hex> is allowed (image refs
// only; container {id} uses idSegment, which rejects @).
var nameSegment = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,255}(?:@sha256:[0-9a-fA-F]{64})?$`)

// apiVersionPrefix matches /v1.41 style Engine API version prefixes.
var apiVersionPrefix = regexp.MustCompile(`^/v[0-9]+\.[0-9]+`)

type compiledCall struct {
	method string
	parts  []pathPart
	call   Rule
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

type profileCompiled struct {
	calls []compiledCall
	ok    bool
}

var (
	compileMu sync.Mutex
	compiled  = map[string]*profileCompiled{}
)

func ensureCompiled(p Profile) *profileCompiled {
	compileMu.Lock()
	defer compileMu.Unlock()
	if c, ok := compiled[p.Name]; ok {
		return c
	}
	c := &profileCompiled{calls: make([]compiledCall, 0, len(p.Rules)), ok: true}
	for _, r := range p.Rules {
		parts, err := parsePathPattern(r.Path)
		if err != nil {
			c.ok = false
			compiled[p.Name] = c
			return c
		}
		c.calls = append(c.calls, compiledCall{
			method: r.Method,
			parts:  parts,
			call:   r,
		})
	}
	compiled[p.Name] = c
	return c
}

// ResetCompiled clears compiled profiles. For tests only.
func ResetCompiled() {
	compileMu.Lock()
	compiled = map[string]*profileCompiled{}
	compileMu.Unlock()
}

var errBadPattern = errors.New("dockerallow: bad path pattern")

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

// StripAPIVersion removes a leading /v1.N Engine API version prefix.
func StripAPIVersion(path string) string {
	loc := apiVersionPrefix.FindStringIndex(path)
	if loc == nil {
		return path
	}
	rest := path[loc[1]:]
	if rest == "" {
		return "/"
	}
	return rest
}

// Match reports whether method and path (with or without /{APIVersion} and
// with or without a query string) match a profile rule and pass query rules.
// Method compared exactly (no ToUpper): a lowercase "get" is refused.
func Match(p Profile, method, path string) (Rule, bool) {
	rawQuery := ""
	if i := strings.IndexByte(path, '?'); i >= 0 {
		rawQuery = path[i+1:]
		path = path[:i]
	}
	return match(p, method, path, rawQuery)
}

// MatchURL is like Match but refuses Opaque and Fragment URLs before matching.
func MatchURL(p Profile, method string, u *url.URL) (Rule, bool) {
	if u == nil {
		return Rule{}, false
	}
	if u.Opaque != "" || u.Fragment != "" {
		return Rule{}, false
	}
	path := u.Path
	rawQuery := u.RawQuery
	if i := strings.IndexByte(path, '?'); i >= 0 {
		// Defensive: Path should not carry a query.
		if rawQuery == "" {
			rawQuery = path[i+1:]
		}
		path = path[:i]
	}
	return match(p, method, path, rawQuery)
}

func match(p Profile, method, path, rawQuery string) (Rule, bool) {
	pc := ensureCompiled(p)
	if !pc.ok {
		return Rule{}, false
	}
	path = StripAPIVersion(path)
	for _, c := range pc.calls {
		if method != c.method {
			continue
		}
		if !matchParts(c.parts, path) {
			continue
		}
		if !queryOK(c.call.Query, rawQuery) {
			return Rule{}, false
		}
		return c.call, true
	}
	return Rule{}, false
}

func queryOK(rules []QueryRule, rawQuery string) bool {
	if len(rules) == 0 {
		return true
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return false
	}
	for _, q := range rules {
		switch q.Kind {
		case QueryDenyAlways:
			return false
		case QueryParamAbsentOrFalsy:
			if q.Param == "" {
				return false
			}
			if vals, ok := values[q.Param]; ok {
				for _, v := range vals {
					if isTruthy(v) {
						return false
					}
				}
			}
		default:
			return false
		}
	}
	return true
}

func isTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "false", "no":
		return false
	default:
		return true
	}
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

// LogBucketKey maps a refused request onto a bounded key: a profile rule
// pattern (method + path template) when the path loosely matches that entry,
// otherwise the single "other" bucket. Never keys on the raw path.
func LogBucketKey(p Profile, method, path string) string {
	pc := ensureCompiled(p)
	if !pc.ok {
		return "other"
	}
	path = StripAPIVersion(path)
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	for _, c := range pc.calls {
		if method == c.method && matchPartsLoose(c.parts, path) {
			return c.method + " " + c.call.Path
		}
	}
	return "other"
}

// matchPartsLoose is like matchParts but accepts any non-empty, non-dot
// segment for {id} / {name}. Used only to bucket refusal logs.
func matchPartsLoose(parts []pathPart, path string) bool {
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
			if seg == "" || seg == "." || seg == ".." {
				return false
			}
			rest = next
		case kindName:
			return matchNameLoose(parts[i+1:], seg, next)
		}
	}
	return rest == ""
}

func matchNameLoose(after []pathPart, firstSeg, rest string) bool {
	seg := firstSeg
	tail := rest
	for {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		if len(after) == 0 {
			return tail == ""
		}
		if matchPartsLoose(after, tail) {
			return true
		}
		if tail == "" || tail[0] != '/' {
			return false
		}
		tail = tail[1:]
		seg, tail = cutSegment(tail)
	}
}

// NeedsLargeRequestBody reports whether method+path may carry a large request
// body (build context, image load). The proxy must not wrap these with
// MaxBytesReader.
func NeedsLargeRequestBody(method, path string) bool {
	path = StripAPIVersion(path)
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	if method != "POST" {
		return false
	}
	switch path {
	case "/build", "/images/load", "/images/create":
		return true
	default:
		return false
	}
}
