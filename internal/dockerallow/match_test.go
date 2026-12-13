package dockerallow

import (
	"net/http"
	"net/url"
	"testing"
)

func TestAgentMatchesAllowedCalls(t *testing.T) {
	samples := []struct{ method, path string }{
		{http.MethodGet, "/version"},
		{http.MethodGet, "/containers/json"},
		{http.MethodGet, "/containers/abcdef123456/json"},
		{http.MethodGet, "/containers/abcdef123456/stats"},
		{http.MethodGet, "/containers/abcdef123456/logs"},
		{http.MethodPost, "/containers/abcdef123456/restart"},
		{http.MethodGet, "/images/alpine:3.20/json"},
		{http.MethodPost, "/images/create"},
		{http.MethodGet, "/networks"},
		{http.MethodGet, "/events"},
	}
	if len(samples) != len(Agent.Rules) {
		t.Fatalf("sample count %d != Agent.Rules %d", len(samples), len(Agent.Rules))
	}
	for _, s := range samples {
		if _, ok := Match(Agent, s.method, "/v1.41"+s.path); !ok {
			t.Errorf("Agent refused %s %s", s.method, s.path)
		}
	}
}

func TestMatchRejectsLowercaseMethod(t *testing.T) {
	if _, ok := Match(Agent, "get", "/version"); ok {
		t.Fatal(`Match("get", /version) = true, want false`)
	}
}

func TestMatchRejectsOpaqueAndFragment(t *testing.T) {
	u := &url.URL{Path: "/version", Opaque: "x"}
	if _, ok := MatchURL(Agent, http.MethodGet, u); ok {
		t.Fatal("Opaque URL allowed")
	}
	u = &url.URL{Path: "/version", Fragment: "x"}
	if _, ok := MatchURL(Agent, http.MethodGet, u); ok {
		t.Fatal("Fragment URL allowed")
	}
}

func TestMatchImageNameWithSlashAndDigest(t *testing.T) {
	path := "/images/ghcr.io/org/app:1.2.3/json"
	if _, ok := Match(Agent, http.MethodGet, path); !ok {
		t.Fatalf("image path refused: %s", path)
	}
	path = "/images/alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/json"
	if _, ok := Match(Agent, http.MethodGet, path); !ok {
		t.Fatalf("digest ref refused: %s", path)
	}
}

func TestDeployContainerDeleteQuery(t *testing.T) {
	id := "/containers/abcdef123456"
	cases := []struct {
		path string
		ok   bool
	}{
		{id, true},
		{id + "?v=0", true},
		{id + "?v=false", true},
		{id + "?v=1", false},
		{id + "?v=true", false},
		{id + "?v=TRUE", false},
		{id + "?force=1&v=1", false},
		{id + "?v=none", false}, // "none" is truthy
	}
	for _, tc := range cases {
		_, ok := Match(Deploy, http.MethodDelete, tc.path)
		if ok != tc.ok {
			t.Errorf("DELETE %s: got %v want %v", tc.path, ok, tc.ok)
		}
	}
}

func TestDeployRefusesVolumeDeleteAndPrune(t *testing.T) {
	refusals := []struct{ method, path string }{
		{http.MethodDelete, "/volumes/myvol"},
		{http.MethodPost, "/containers/prune"},
		{http.MethodPost, "/images/prune"},
		{http.MethodPost, "/volumes/prune"},
		{http.MethodPost, "/networks/prune"},
		{http.MethodPost, "/build/prune"},
	}
	for _, tc := range refusals {
		if _, ok := Match(Deploy, tc.method, tc.path); ok {
			t.Errorf("%s %s allowed, want refused", tc.method, tc.path)
		}
	}
}

func TestDeployAllowsRename(t *testing.T) {
	if _, ok := Match(Deploy, http.MethodPost, "/containers/abcdef123456/rename"); !ok {
		t.Fatal("rename refused")
	}
}

func TestStripAPIVersion(t *testing.T) {
	cases := []struct{ in, want string }{
		{"/v1.41/version", "/version"},
		{"/v1.45/images/get", "/images/get"},
		{"/v1.24/version", "/version"},
		{"/v1.60/version", "/version"},
		{"/v1.23/version", "/v1.23/version"}, // below tolerant range
		{"/v1.61/version", "/v1.61/version"}, // above tolerant range
		{"/version", "/version"},
		{"/_ping", "/_ping"},
		{"/v1.41", "/"},
	}
	for _, tc := range cases {
		if got := StripAPIVersion(tc.in); got != tc.want {
			t.Errorf("StripAPIVersion(%q)=%q want %q", tc.in, got, tc.want)
		}
	}
}

func TestStripAPIVersionExact(t *testing.T) {
	if got := StripAPIVersionExact("/v1.41/version", "v1.41"); got != "/version" {
		t.Fatalf("exact strip = %q", got)
	}
	if got := StripAPIVersionExact("/v1.45/version", "v1.41"); got != "/v1.45/version" {
		t.Fatalf("non-exact left intact = %q", got)
	}
}

func TestAgentExactAPIVersionVsDeployTolerant(t *testing.T) {
	if _, ok := Match(Agent, http.MethodGet, "/v1.45/version"); ok {
		t.Fatal("agent accepted non-exact API version")
	}
	if _, ok := Match(Agent, http.MethodGet, "/v1.41/version"); !ok {
		t.Fatal("agent refused pinned API version")
	}
	if _, ok := Match(Deploy, http.MethodGet, "/v1.45/version"); !ok {
		t.Fatal("deploy refused negotiated API version")
	}
	if _, ok := Match(Deploy, http.MethodGet, "/v1.61/version"); ok {
		t.Fatal("deploy accepted out-of-range API version")
	}
}

func TestMatchRefusesEncodedQueryInPath(t *testing.T) {
	// Decoded '?' in the path must not be treated as the query start.
	cases := []string{
		"/containers/abcdef123456/start?/kill",
		"/containers/abcdef123456/start#/kill",
		"/containers/abcdef123456/start\\/kill",
		"/containers/abcdef123456/start\x00/kill",
		"/containers/abcdef123456/start\n/kill",
	}
	for _, path := range cases {
		if _, ok := Match(Deploy, http.MethodPost, path); ok {
			t.Errorf("path with unsafe char allowed: %q", path)
		}
		u := &url.URL{Path: path}
		if _, ok := MatchURL(Deploy, http.MethodPost, u); ok {
			t.Errorf("MatchURL allowed unsafe path: %q", path)
		}
	}
}

func TestQuerySmugglingRefuse(t *testing.T) {
	// A second v=1 must still refuse even if v=0 appears first.
	path := "/containers/abcdef123456?v=0&v=1"
	if _, ok := Match(Deploy, http.MethodDelete, path); ok {
		t.Fatal("smuggled v=1 allowed")
	}
}

func TestNeedsLargeRequestBodyOmitsImagesLoad(t *testing.T) {
	if NeedsLargeRequestBody(http.MethodPost, "/images/load") {
		t.Fatal("/images/load must not be treated as large-body")
	}
	if !NeedsLargeRequestBody(http.MethodPost, "/build") {
		t.Fatal("/build should allow large body")
	}
}

func TestByNameReturnsRuleCopies(t *testing.T) {
	p, ok := ByName(NameDeploy)
	if !ok {
		t.Fatal("missing deploy")
	}
	if len(p.Rules) == 0 {
		t.Fatal("no rules")
	}
	p.Rules[0].Method = "MUTATED"
	p2, _ := ByName(NameDeploy)
	if p2.Rules[0].Method == "MUTATED" {
		t.Fatal("ByName shared mutable Rules slice")
	}
}

func TestSessionAndGrpcUpgradeFlag(t *testing.T) {
	for _, path := range []string{"/session", "/grpc"} {
		r, ok := Match(Deploy, http.MethodPost, path)
		if !ok {
			t.Fatalf("%s not allowed", path)
		}
		if !r.Upgrade {
			t.Fatalf("%s missing Upgrade flag", path)
		}
	}
	r, ok := Match(Deploy, http.MethodGet, "/containers/json")
	if !ok || r.Upgrade {
		t.Fatalf("containers/json Upgrade=%v ok=%v", r.Upgrade, ok)
	}
}
