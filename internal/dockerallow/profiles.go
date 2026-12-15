package dockerallow

import "net/http"

// AgentAPIVersion is the Engine API version the agent's own client pins and sends.
// The agent profile accepts only this version; internal/agent/dockerapi.APIVersion
// is defined from it, so the two cannot drift.
const AgentAPIVersion = "v1.41"

// Agent is exactly today's dockerapi.AllowedCalls (monitoring, logs, events,
// restart, pull). Shared with the in-process filter so there is one list.
// ExactAPIVersion keeps the in-agent filter pinned to the client API version.
var Agent = Profile{
	Name:            NameAgent,
	ExactAPIVersion: AgentAPIVersion,
	Rules: []Rule{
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
	},
}

// Observe is the agent profile without any write call (#163). An agent in
// mode observe dials observe.sock, so a compromised agent cannot change the
// host. Derived in code, so the two lists cannot drift.
var Observe = readOnly(Agent, NameObserve)

// readOnly returns a copy of p named name that keeps only the GET and HEAD rules.
func readOnly(p Profile, name string) Profile {
	out := Profile{Name: name, ExactAPIVersion: p.ExactAPIVersion}
	for _, r := range p.Rules {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			out.Rules = append(out.Rules, r)
		}
	}
	return out
}

// Inventory is the read-only profile for haetae-inventory (Syft). Derived by
// tracing a scan of alpine:3.20 against a recording proxy (see
// testdata/inventory_trace.json), plus GET /version so --check can probe every
// socket (ADR 0003).
var Inventory = Profile{
	Name: NameInventory,
	Rules: []Rule{
		{Method: http.MethodHead, Path: "/_ping", Purpose: "daemon reachability (Syft/docker client)"},
		{Method: http.MethodGet, Path: "/version", Purpose: "daemon version (--check and clients)"},
		{Method: http.MethodGet, Path: "/images/{name}/json", Purpose: "image inspect before save"},
		{Method: http.MethodGet, Path: "/images/get", Purpose: "image save/export for Syft catalog"},
	},
}

// Deploy is the profile for docker / docker compose CLI used by deploy and
// ingress. No volume DELETE, no prune, container DELETE refused when v is
// truthy, AutoRemove on create refused by the proxy body check. Exec is
// omitted: compose up -d does not call it (traced).
var Deploy = Profile{
	Name: NameDeploy,
	Rules: []Rule{
		{Method: http.MethodHead, Path: "/_ping", Purpose: "CLI daemon ping"},
		{Method: http.MethodGet, Path: "/version", Purpose: "CLI version negotiation"},
		{Method: http.MethodGet, Path: "/info", Purpose: "CLI daemon info"},
		{Method: http.MethodGet, Path: "/events", Purpose: "compose progress / wait"},

		{Method: http.MethodGet, Path: "/containers/json", Purpose: "list containers"},
		{Method: http.MethodGet, Path: "/containers/{id}/json", Purpose: "inspect container"},
		{Method: http.MethodPost, Path: "/containers/create", Purpose: "create container"},
		{Method: http.MethodPost, Path: "/containers/{id}/start", Purpose: "start container"},
		{Method: http.MethodPost, Path: "/containers/{id}/stop", Purpose: "stop container"},
		{Method: http.MethodPost, Path: "/containers/{id}/restart", Purpose: "restart container"},
		{Method: http.MethodPost, Path: "/containers/{id}/wait", Purpose: "wait for container"},
		{Method: http.MethodPost, Path: "/containers/{id}/rename", Purpose: "compose recreate rename"},
		{
			Method:  http.MethodDelete,
			Path:    "/containers/{id}",
			Purpose: "remove container (anonymous volumes refused via query)",
			Query:   []QueryRule{{Kind: QueryParamAbsentOrFalsy, Param: "v"}},
		},

		{Method: http.MethodGet, Path: "/networks", Purpose: "list networks"},
		{Method: http.MethodGet, Path: "/networks/{id}", Purpose: "inspect network"},
		{Method: http.MethodPost, Path: "/networks/create", Purpose: "create network"},
		{Method: http.MethodPost, Path: "/networks/{id}/connect", Purpose: "connect container to network"},
		{Method: http.MethodPost, Path: "/networks/{id}/disconnect", Purpose: "disconnect container from network"},
		{Method: http.MethodDelete, Path: "/networks/{id}", Purpose: "remove network"},

		{Method: http.MethodGet, Path: "/volumes", Purpose: "list volumes"},
		{Method: http.MethodGet, Path: "/volumes/{name}", Purpose: "inspect volume"},
		{Method: http.MethodPost, Path: "/volumes/create", Purpose: "create volume"},
		// DELETE /volumes/{name} is never allowed (operator never deletes data).
		{
			Method:  http.MethodDelete,
			Path:    "/volumes/{name}",
			Purpose: "refuse volume delete",
			Query:   []QueryRule{{Kind: QueryDenyAlways}},
		},

		{Method: http.MethodGet, Path: "/images/json", Purpose: "list images"},
		{Method: http.MethodGet, Path: "/images/{name}/json", Purpose: "inspect image"},
		{Method: http.MethodPost, Path: "/images/create", Purpose: "pull / import image"},
		{Method: http.MethodPost, Path: "/images/{name}/tag", Purpose: "tag image"},
		{Method: http.MethodPost, Path: "/build", Purpose: "docker build (legacy builder)"},
		{Method: http.MethodPost, Path: "/session", Purpose: "BuildKit session upgrade", Upgrade: true},
		{Method: http.MethodPost, Path: "/grpc", Purpose: "BuildKit grpc upgrade", Upgrade: true},

		// Prune is never allowed on any resource.
		{Method: http.MethodPost, Path: "/containers/prune", Purpose: "refuse prune", Query: []QueryRule{{Kind: QueryDenyAlways}}},
		{Method: http.MethodPost, Path: "/images/prune", Purpose: "refuse prune", Query: []QueryRule{{Kind: QueryDenyAlways}}},
		{Method: http.MethodPost, Path: "/volumes/prune", Purpose: "refuse prune", Query: []QueryRule{{Kind: QueryDenyAlways}}},
		{Method: http.MethodPost, Path: "/networks/prune", Purpose: "refuse prune", Query: []QueryRule{{Kind: QueryDenyAlways}}},
		{Method: http.MethodPost, Path: "/build/prune", Purpose: "refuse prune", Query: []QueryRule{{Kind: QueryDenyAlways}}},
	},
}

func init() {
	mustCompileProfile(&Agent)
	mustCompileProfile(&Observe)
	mustCompileProfile(&Inventory)
	mustCompileProfile(&Deploy)
}

// ByName returns a clone of the profile for a socket name, or false if unknown.
func ByName(name string) (Profile, bool) {
	switch name {
	case NameAgent:
		return Agent.Clone(), true
	case NameObserve:
		return Observe.Clone(), true
	case NameInventory:
		return Inventory.Clone(), true
	case NameDeploy:
		return Deploy.Clone(), true
	default:
		return Profile{}, false
	}
}

// All returns clones of the served profiles in socket order.
func All() []Profile {
	return []Profile{Agent.Clone(), Observe.Clone(), Inventory.Clone(), Deploy.Clone()}
}
