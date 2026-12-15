// Package dockerallow holds Docker Engine API allowlists as data, shared by
// the in-process agent filter and haetae-dockerproxy (ADR 0003).
package dockerallow

// Rule is one Docker Engine API request a profile may allow (or explicitly
// deny via Query). Path is the Engine path after /{APIVersion}, with {id} or
// {name} for path placeholders.
//
// Upgrade, when true, permits Connection upgrade (h2c or tcp only) on this
// rule; it is only meaningful for the deploy profile's /session and /grpc.
type Rule struct {
	Method  string
	Path    string
	Purpose string
	Query   []QueryRule
	Upgrade bool
}

// QueryRule constrains or denies a Rule after method and path match.
type QueryRule struct {
	Kind  QueryKind
	Param string // for QueryParamAbsentOrFalsy
}

// QueryKind selects how a QueryRule is applied.
type QueryKind int

const (
	// QueryParamAbsentOrFalsy refuses when Param is present and truthy.
	// Truthy means any value other than "", "0", "false", or "no"
	// (case-insensitive, trimmed). Notably "none" is truthy.
	QueryParamAbsentOrFalsy QueryKind = iota
	// QueryDenyAlways refuses whenever the rule's method and path match
	// (e.g. prune endpoints).
	QueryDenyAlways
)

// Profile is a named allowlist used by one proxy socket.
// Rules are immutable after package init; callers that need a mutable copy
// should use Clone.
type Profile struct {
	Name string
	// ExactAPIVersion, when non-empty (e.g. "v1.41"), only that Engine API
	// version prefix is stripped. When empty, the matcher accepts /v1.24
	// through /v1.60 (Docker CLI version negotiation).
	ExactAPIVersion string
	Rules           []Rule

	pc *profileCompiled // set once at init; shared across Clone copies
}

// Names of the sockets/profiles from ADR 0003, and observe from #163.
const (
	NameAgent     = "agent"
	NameInventory = "inventory"
	NameDeploy    = "deploy"
	NameObserve   = "observe"
)

// Clone returns a Profile with a deep copy of Rules. The compiled matcher is
// shared (immutable).
func (p Profile) Clone() Profile {
	out := p
	out.Rules = copyRules(p.Rules)
	return out
}

func copyRules(rules []Rule) []Rule {
	if rules == nil {
		return nil
	}
	out := make([]Rule, len(rules))
	for i, r := range rules {
		out[i] = r
		if r.Query != nil {
			q := make([]QueryRule, len(r.Query))
			copy(q, r.Query)
			out[i].Query = q
		}
	}
	return out
}
