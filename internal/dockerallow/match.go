package dockerallow

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// idSegment matches a Docker container/network id (hex 12–64) or a name.
// One path segment only: no slash, so path-traversal and %2F smuggling fail.
var idSegment = regexp.MustCompile(`^(?:[0-9a-fA-F]{12,64}|[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127})$`)

// nameSegment is one path segment of an image ref (no slash, no "."/"..").
// An optional content digest suffix @sha256:<64 hex> is allowed (image refs
// only; container {id} uses idSegment, which rejects @).
var nameSegment = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,255}(?:@sha256:[0-9a-fA-F]{64})?$`)

// apiVersionPrefix matches /v1.41 style Engine API version prefixes.
var apiVersionPrefix = regexp.MustCompile(`^/v([0-9]+)\.([0-9]+)`)

const (
	apiMinorMin = 24
	apiMinorMax = 60
)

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

func compileProfile(p Profile) *profileCompiled {
	c := &profileCompiled{calls: make([]compiledCall, 0, len(p.Rules)), ok: true}
	for _, r := range p.Rules {
		parts, err := parsePathPattern(r.Path)
		if err != nil {
			c.ok = false
			return c
		}
		c.calls = append(c.calls, compiledCall{
			method: r.Method,
			parts:  parts,
			call:   r,
		})
	}
	return c
}

func mustCompileProfile(p *Profile) {
	p.Rules = copyRules(p.Rules)
	c := compileProfile(*p)
	if !c.ok {
		panic(fmt.Sprintf("dockerallow: bad path pattern in profile %q", p.Name))
	}
	p.pc = c
}

func (p Profile) compiled() *profileCompiled {
	if p.pc != nil {
		return p.pc
	}
	return compileProfile(p)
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

// StripAPIVersion removes a leading /v1.N Engine API version prefix when N is
// in [24, 60] (proxy-tolerant range for Docker CLI negotiation). Other
// prefixes are left intact so matching fails closed.
func StripAPIVersion(path string) string {
	return stripAPIVersion(path, "")
}

// StripAPIVersionExact removes a leading /{version} prefix only when it equals
// version (e.g. "v1.41"). Used by the in-agent filter, which always sends its
// pinned APIVersion.
func StripAPIVersionExact(path, version string) string {
	return stripAPIVersion(path, version)
}

func stripAPIVersion(path, exact string) string {
	m := apiVersionPrefix.FindStringSubmatch(path)
	if m == nil {
		return path
	}
	full := m[0] // /v1.41
	if exact != "" {
		want := exact
		if !strings.HasPrefix(want, "/") {
			want = "/" + want
		}
		if full != want {
			return path
		}
	} else {
		major, err1 := strconv.Atoi(m[1])
		minor, err2 := strconv.Atoi(m[2])
		if err1 != nil || err2 != nil || major != 1 || minor < apiMinorMin || minor > apiMinorMax {
			return path
		}
	}
	rest := path[len(full):]
	if rest == "" {
		return "/"
	}
	return rest
}

func (p Profile) stripVersion(path string) string {
	if p.ExactAPIVersion != "" {
		return StripAPIVersionExact(path, p.ExactAPIVersion)
	}
	return StripAPIVersion(path)
}

// PathSafe reports whether a decoded request path is acceptable for matching:
// no '?', '#', '\', NUL or control characters, and every path segment is
// printable ASCII (no spaces). Encoded forms that decode to these must be
// refused by the caller before Match (see dockerproxy.pathClean).
func PathSafe(path string) bool {
	if path == "" {
		return false
	}
	for i := 0; i < len(path); i++ {
		c := path[i]
		if c == '?' || c == '#' || c == '\\' || c == 0 || c < 0x20 || c == 0x7f {
			return false
		}
	}
	rest := path
	for rest != "" {
		if rest[0] != '/' {
			return false
		}
		rest = rest[1:]
		seg, next := cutSegment(rest)
		rest = next
		if !segmentPrintableASCII(seg) {
			return false
		}
	}
	return true
}

func segmentPrintableASCII(seg string) bool {
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	// Also reject unicode controls if somehow present as runes (defensive).
	for _, r := range seg {
		if r > unicode.MaxASCII || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// Match reports whether method and path (with or without /{APIVersion} and
// with or without a query string) match a profile rule and pass query rules.
// Method compared exactly (no ToUpper): a lowercase "get" is refused.
// A decoded path that contains '?', '#', '\', NUL or controls is refused.
// When path includes a query (first '?'), a query that still contains '/' is
// refused so a decoded %3F cannot turn "/start?/kill" into an allowed "/start".
func Match(p Profile, method, path string) (Rule, bool) {
	rawQuery := ""
	if i := strings.IndexByte(path, '?'); i >= 0 {
		rawQuery = path[i+1:]
		path = path[:i]
		if strings.Contains(rawQuery, "/") {
			return Rule{}, false
		}
	}
	if !PathSafe(path) {
		return Rule{}, false
	}
	return match(p, method, path, rawQuery)
}

// MatchURL is like Match but refuses Opaque and Fragment URLs before matching.
// A Path that contains '?', '#', '\', NUL or controls is refused (no parsing
// differential that treats an encoded %3F as the query start).
func MatchURL(p Profile, method string, u *url.URL) (Rule, bool) {
	if u == nil {
		return Rule{}, false
	}
	if u.Opaque != "" || u.Fragment != "" {
		return Rule{}, false
	}
	path := u.Path
	if !PathSafe(path) {
		return Rule{}, false
	}
	return match(p, method, path, u.RawQuery)
}

func match(p Profile, method, path, rawQuery string) (Rule, bool) {
	pc := p.compiled()
	if !pc.ok {
		return Rule{}, false
	}
	path = p.stripVersion(path)
	if !PathSafe(path) {
		return Rule{}, false
	}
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

// isTruthy reports whether a query parameter value counts as true.
// "", "0", "false", and "no" (case-insensitive, trimmed) are falsy;
// every other value — including "none" — is truthy.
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
	pc := p.compiled()
	if !pc.ok {
		return "other"
	}
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	path = p.stripVersion(path)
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
// body (build context, image create/pull). The proxy must not wrap these with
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
	case "/build", "/images/create":
		return true
	default:
		return false
	}
}
