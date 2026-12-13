// Package dockerallow holds Docker Engine API allowlists as data, shared by
// the in-process agent filter and haetae-dockerproxy (ADR 0003).
package dockerallow

// Rule is one Docker Engine API request a profile may allow (or explicitly
// deny via Query). Path is the Engine path after /{APIVersion}, with {id} or
// {name} for path placeholders.
type Rule struct {
	Method  string
	Path    string
	Purpose string
	Query   []QueryRule
}

// QueryRule constrains or denies a Rule after method and path match.
type QueryRule struct {
	Kind  QueryKind
	Param string // for QueryParamAbsentOrFalsy
}

// QueryKind selects how a QueryRule is applied.
type QueryKind int

const (
	// QueryParamAbsentOrFalsy refuses when Param is present and truthy
	// (e.g. container remove with v=1 / v=true).
	QueryParamAbsentOrFalsy QueryKind = iota
	// QueryDenyAlways refuses whenever the rule's method and path match
	// (e.g. prune endpoints).
	QueryDenyAlways
)

// Profile is a named allowlist used by one proxy socket.
type Profile struct {
	Name  string
	Rules []Rule
}

// Names of the three sockets/profiles from ADR 0003.
const (
	NameAgent     = "agent"
	NameInventory = "inventory"
	NameDeploy    = "deploy"
)
