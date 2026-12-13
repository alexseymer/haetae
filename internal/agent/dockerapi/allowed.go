package dockerapi

import (
	"github.com/alexseymer/haetae/internal/dockerallow"
)

// AllowedCall is one Docker Engine API request the agent issues through this
// package. Path is the Engine path after /{APIVersion}, with {id} or {name}
// for path placeholders; query strings are not part of the pattern.
type AllowedCall = dockerallow.Rule

// AllowedCalls names every Docker Engine API call the agent makes today via
// Client (see dockerapi.go and logs.go). Deploy and ingress talk to Docker
// through the CLI instead; that path is out of this list (threat-model.md).
// Calls outside this list are refused by the HTTP transport filter (H6).
// The source of truth is dockerallow.Agent (ADR 0003).
var AllowedCalls = dockerallow.Agent.Rules

// MatchAllowed reports whether method and path (with or without /{APIVersion}
// and with or without a query string) match an AllowedCalls entry.
// {id} is a single hex id or container-name segment; {name} is one or more
// image-ref segments. Dot segments ("." / "..") never match.
func MatchAllowed(method, path string) (AllowedCall, bool) {
	return dockerallow.Match(dockerallow.Agent, method, path)
}

func stripAPIVersion(path string) string {
	return dockerallow.StripAPIVersion(path)
}
