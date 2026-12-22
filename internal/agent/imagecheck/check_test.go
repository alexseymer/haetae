package imagecheck

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexseymer/haetae/internal/agent/dockerapi"
)

// fakeRegistry serves h over plain HTTP on loopback (no token realm) and counts
// every request. The returned ref is a container image on that server.
func fakeRegistry(t *testing.T, h http.HandlerFunc) (chk *Checker, ref string, requests *atomic.Int32) {
	t.Helper()
	requests = &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")
	chk = &Checker{
		Registry: &RegistryClient{HTTP: srv.Client(), Timeout: 2 * time.Second},
		Log:      slog.Default(),
	}
	return chk, host + "/library/hello:latest", requests
}

func containers(ref string, n int) []dockerapi.ContainerSummary {
	list := make([]dockerapi.ContainerSummary, 0, n)
	for i := 0; i < n; i++ {
		list = append(list, dockerapi.ContainerSummary{ID: fmt.Sprintf("c%03d", i), Image: ref})
	}
	return list
}

func TestCandidateUnchangedDigestIsOK(t *testing.T) {
	manifest := []byte(`{"schemaVersion":2,"layers":[]}`)
	digest := "sha256:" + sha256hex(manifest)
	chk, ref, _ := fakeRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
		w.Header().Set("Docker-Content-Digest", digest)
		_, _ = w.Write(manifest)
	})
	got := chk.round(context.Background(), containers(ref, 1))
	if len(got) != 1 || got[0].Status != "ok" || got[0].CandidateDigest != digest || got[0].Error != "" {
		t.Fatalf("got %+v", got)
	}
}

func TestCandidateTagGone(t *testing.T) {
	chk, ref, _ := fakeRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	got := chk.round(context.Background(), containers(ref, 1))
	if len(got) != 1 || got[0].Status != "tag_gone" || got[0].CandidateDigest != "" {
		t.Fatalf("got %+v", got)
	}
}

func TestCandidateUnauthorizedIsNotOK(t *testing.T) {
	chk, ref, _ := fakeRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	got := chk.round(context.Background(), containers(ref, 1))
	if len(got) != 1 || got[0].Status != "unknown" || !strings.Contains(got[0].Error, "credentials") {
		t.Fatalf("got %+v", got)
	}
}

func TestCandidateRateLimitStopsRound(t *testing.T) {
	chk, ref, requests := fakeRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	got := chk.round(context.Background(), containers(ref, 3))
	if len(got) != 3 {
		t.Fatalf("got %d candidates", len(got))
	}
	for _, c := range got {
		if c.Status != "unknown" || c.Error != "registry rate limit" {
			t.Fatalf("got %+v", c)
		}
	}
	if n := requests.Load(); n != 1 {
		t.Fatalf("registry saw %d requests, want 1", n)
	}
}

func TestCandidateTimeoutIsUnknown(t *testing.T) {
	chk, ref, _ := fakeRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
	})
	chk.Registry.Timeout = 50 * time.Millisecond
	got := chk.round(context.Background(), containers(ref, 1))
	if len(got) != 1 || got[0].Status != "unknown" || !strings.HasPrefix(got[0].Error, "registry unreachable") {
		t.Fatalf("got %+v", got)
	}
}

func TestImageCheckOptOutMakesNoRequest(t *testing.T) {
	chk, _, requests := fakeRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	chk.Disabled = true
	chk.Run(context.Background())
	chk.Check(context.Background())
	if n := requests.Load(); n != 0 {
		t.Fatalf("registry saw %d requests with the opt-out, want 0", n)
	}
}

func TestImageCheckOptOutReadFromEnvironment(t *testing.T) {
	t.Setenv(envImageCheck, "off")
	if !New(nil, nil, nil).Disabled {
		t.Fatal("HAETAE_AGENT_IMAGECHECK=off did not disable the check")
	}
	t.Setenv(envImageCheck, "")
	if New(nil, nil, nil).Disabled {
		t.Fatal("an unset opt-out must leave the check on")
	}
}

func TestCandidateLookupCapPerRound(t *testing.T) {
	manifest := []byte(`{"schemaVersion":2,"layers":[]}`)
	digest := "sha256:" + sha256hex(manifest)
	chk, ref, requests := fakeRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Docker-Content-Digest", digest)
		_, _ = w.Write(manifest)
	})
	got := chk.round(context.Background(), containers(ref, maxLookupsPerRound+1))
	if n := requests.Load(); n != maxLookupsPerRound {
		t.Fatalf("registry saw %d requests, want %d", n, maxLookupsPerRound)
	}
	last := got[len(got)-1]
	if last.Status != "unknown" || last.Error != "daily lookup limit reached" {
		t.Fatalf("last candidate %+v", last)
	}
}

func TestCandidateDigestMultiPlatformIndex(t *testing.T) {
	info := ManifestInfo{Digest: "sha256:child", IndexDigest: "sha256:index"}
	for _, tc := range []struct {
		name, running, want string
	}{
		{"running is the index digest: same image", "sha256:index", "sha256:index"},
		{"running is the platform manifest: same image", "sha256:child", "sha256:child"},
		{"running is an older index: changed", "sha256:oldindex", "sha256:child"},
		{"running unknown", "", "sha256:child"},
	} {
		if got := candidateDigest(info, tc.running); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
	single := ManifestInfo{Digest: "sha256:m"}
	if got := candidateDigest(single, "sha256:m"); got != "sha256:m" {
		t.Errorf("single manifest: got %s", got)
	}
	if got := candidateDigest(single, ""); got != "sha256:m" {
		t.Errorf("single manifest, running unknown: got %s", got)
	}
	if got := candidateDigest(single, "sha256:old"); got != "sha256:m" {
		t.Errorf("single manifest, tag changed: got %s", got)
	}
}

// An update pins the container to repo@digest and leaves the Compose file
// reference in a label; the check must follow it, and only it.
func TestPinnedContainerFollowsComposeRefLabel(t *testing.T) {
	manifest := []byte(`{"schemaVersion":2,"layers":[]}`)
	newDigest := "sha256:" + sha256hex(manifest)
	oldDigest := "sha256:" + strings.Repeat("a", 64)
	var path atomic.Value
	chk, ref, _ := fakeRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		path.Store(r.URL.Path)
		w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
		w.Header().Set("Docker-Content-Digest", newDigest)
		_, _ = w.Write(manifest)
	})
	repo := ref[:strings.LastIndex(ref, ":")]
	pinned := repo + "@" + oldDigest
	mk := func(label, pin string) []dockerapi.ContainerSummary {
		return []dockerapi.ContainerSummary{{ID: "c1", Image: pinned, Labels: dockerapi.Labels{HaetaeImageRef: label, HaetaePinnedDigest: pin}}}
	}

	got := chk.round(context.Background(), mk(ref, oldDigest))
	if len(got) != 1 || got[0].Status != "ok" || got[0].RunningDigest != oldDigest || got[0].CandidateDigest != newDigest || got[0].Image != ref {
		t.Fatalf("with label: got %+v", got)
	}
	if p, _ := path.Load().(string); !strings.Contains(p, "/manifests/latest") {
		t.Errorf("looked up %q, want the tag from the label", p)
	}

	for name, c := range map[string][2]string{
		"no label":                           {"", oldDigest},
		"other repository":                   {"127.0.0.1:1/other/app:latest", oldDigest},
		"label is itself a pin":              {pinned, oldDigest},
		"label from an image, no pin digest": {ref, ""},
		"pin digest of another image":        {ref, newDigest},
	} {
		got := chk.round(context.Background(), mk(c[0], c[1]))
		if len(got) != 1 || got[0].Status != "unknown" || got[0].Error != "digest-pinned reference cannot change" || got[0].RunningDigest != oldDigest {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

func TestSameRepoRefDockerHubSpellings(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"nginx:1", "docker.io/library/nginx@sha256:aa", true},
		{"library/nginx:1", "index.docker.io/library/nginx@sha256:aa", true},
		{"nginx:1", "nginx2@sha256:aa", false},
		{"ghcr.io/a/b:1", "ghcr.io/a/b@sha256:aa", true},
		{"ghcr.io/a/b:1", "ghcr.io/a/c@sha256:aa", false},
		{"localhost:5000/demo:1", "localhost:5000/demo@sha256:aa", true},
	} {
		if got := sameRepoRef(tc.a, tc.b); got != tc.want {
			t.Errorf("sameRepoRef(%q, %q) = %v", tc.a, tc.b, got)
		}
	}
}
