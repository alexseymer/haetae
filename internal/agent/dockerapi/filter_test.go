package dockerapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestTransportRefusesDisallowed ensures the allowlist filter refuses calls
// outside AllowedCalls before they reach the socket: every common verb, a
// path-traversal form, and an encoded-slash variant.
func TestTransportRefusesDisallowed(t *testing.T) {
	var hits atomic.Uint64
	c := startUnixServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hits.Add(1)
	}))
	resetRefusedCalls()
	before := RefusedCalls()

	cases := []struct {
		name   string
		method string
		path   string // relative to c.base (includes leading path after version host)
	}{
		{"GET info", http.MethodGet, "/info"},
		{"PUT version", http.MethodPut, "/version"},
		{"POST create", http.MethodPost, "/containers/create"},
		{"PATCH update", http.MethodPatch, "/containers/abcdef123456"},
		{"DELETE container", http.MethodDelete, "/containers/abcdef123456"},
		{"HEAD version", http.MethodHead, "/version"},
		{"OPTIONS version", http.MethodOptions, "/version"},
		{"path traversal", http.MethodGet, "/containers/../version"},
		{"dotdot id", http.MethodGet, "/containers/../../json"},
		{"encoded slash id", http.MethodGet, "/containers/abc%2Fdef/json"},
		{"encoded slash lower", http.MethodGet, "/containers/abc%2fdef/json"},
		{"networks by id", http.MethodGet, "/networks/abc"},
		{"DELETE volume", http.MethodDelete, "/volumes/v1"},
		{"DELETE image", http.MethodDelete, "/images/sha256:x"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(context.Background(), tc.method, c.base+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := c.http.Do(req)
			if resp != nil {
				_ = resp.Body.Close()
				t.Fatalf("unexpected response status %d", resp.StatusCode)
			}
			if !errors.Is(err, ErrCallNotAllowed) {
				t.Fatalf("err = %v, want ErrCallNotAllowed", err)
			}
			var denied *CallNotAllowedError
			if !errors.As(err, &denied) {
				t.Fatalf("err type %T, want *CallNotAllowedError", err)
			}
		})
	}

	if hits.Load() != 0 {
		t.Fatalf("socket received %d requests; filter must refuse before dial/Do completes to handler", hits.Load())
	}
	if got := RefusedCalls() - before; got < uint64(len(cases)) {
		t.Fatalf("RefusedCalls increased by %d, want at least %d", got, len(cases))
	}
}

func TestTransportAllowsListedCalls(t *testing.T) {
	c := startUnixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := stripAPIVersion(r.URL.Path)
		switch {
		case path == "/version":
			_ = json.NewEncoder(w).Encode(map[string]string{"Version": "24.0.0", "ApiVersion": "1.41"})
		default:
			http.NotFound(w, r)
		}
	}))
	v, err := c.Version(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if v.Version != "24.0.0" {
		t.Fatalf("got %+v", v)
	}
}

func TestMatchAllowedPathTraversalAndEncodedSlash(t *testing.T) {
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/" + APIVersion + "/containers/../json"},
		{http.MethodGet, "/" + APIVersion + "/containers/..%2Fjson"},
		{http.MethodGet, "/" + APIVersion + "/containers/abc%2Fdef/json"},
		{http.MethodGet, "/containers/abc/def/json"},
		{http.MethodGet, "/containers/../version"},
		{http.MethodDelete, "/containers/abcdef123456"},
		{http.MethodPost, "/containers/create"},
		{http.MethodGet, "/images/foo/../json"},
		{http.MethodGet, "/networks/abc"},
	} {
		if _, ok := MatchAllowed(tc.method, tc.path); ok {
			t.Errorf("MatchAllowed(%s %s) = true, want false", tc.method, tc.path)
		}
	}
}

func TestMatchAllowedAcceptsImageNameWithSlash(t *testing.T) {
	path := "/" + APIVersion + "/images/ghcr.io/org/app:1.2.3/json"
	if _, ok := MatchAllowed(http.MethodGet, path); !ok {
		t.Fatalf("MatchAllowed GET %s = false, want true", path)
	}
}

func TestInspectImageMultiSegmentThroughFilter(t *testing.T) {
	var gotPath string
	c := startUnixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewEncoder(w).Encode(map[string]any{"Id": "sha256:x", "RepoDigests": []string{}})
	}))
	if _, err := c.InspectImage(context.Background(), "ghcr.io/org/app:1.2.3"); err != nil {
		t.Fatal(err)
	}
	want := "/" + APIVersion + "/images/ghcr.io/org/app:1.2.3/json"
	if gotPath != want {
		t.Fatalf("path = %q, want %q", gotPath, want)
	}
}

func TestMatchAllowedAcceptsContainerHexID(t *testing.T) {
	id := "0123456789ab"
	path := "/" + APIVersion + "/containers/" + id + "/json"
	if _, ok := MatchAllowed(http.MethodGet, path); !ok {
		t.Fatalf("MatchAllowed GET %s = false, want true", path)
	}
}

func TestCallNotAllowedErrorMessage(t *testing.T) {
	err := &CallNotAllowedError{Method: http.MethodDelete, Path: "/v1.41/containers/x"}
	if !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("error = %q", err.Error())
	}
	if !errors.Is(err, ErrCallNotAllowed) {
		t.Fatal("Is ErrCallNotAllowed failed")
	}
}

// Ensure existing Client methods still pass the filter end-to-end (smoke with
// the recording harness from allowed_test).
func TestFilterDoesNotBreakClientSmoke(t *testing.T) {
	c, _, _ := startRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		path := stripAPIVersion(r.URL.Path)
		switch {
		case path == "/version":
			_ = json.NewEncoder(w).Encode(map[string]string{"Version": "24.0.0", "ApiVersion": "1.41"})
		case path == "/containers/json":
			_, _ = w.Write([]byte("[]"))
		case strings.HasSuffix(path, "/json") && strings.HasPrefix(path, "/containers/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Id": "cid", "Name": "/c", "Config": map[string]any{"Tty": false},
			})
		case strings.Contains(path, "/stats"):
			_ = json.NewEncoder(w).Encode(map[string]any{"read": time.Now()})
		case strings.Contains(path, "/logs"):
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(path, "/restart"):
			w.WriteHeader(http.StatusNoContent)
		case path == "/images/create":
			_, _ = w.Write([]byte("{}\n"))
		case strings.HasPrefix(path, "/images/") && strings.HasSuffix(path, "/json"):
			_ = json.NewEncoder(w).Encode(map[string]any{"Id": "sha256:x", "RepoDigests": []string{}})
		case path == "/networks":
			_, _ = w.Write([]byte("[]"))
		case path == "/events":
			flusher, ok := w.(http.Flusher)
			if !ok {
				t.Fatal("no flusher")
			}
			_ = json.NewEncoder(w).Encode(Event{Type: "container", Action: "start", TimeNano: 1})
			flusher.Flush()
			<-r.Context().Done()
		default:
			http.NotFound(w, r)
		}
	})
	ctx := context.Background()
	if _, err := c.Version(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListContainers(ctx, true); err != nil {
		t.Fatal(err)
	}
	if _, err := c.InspectContainer(ctx, "cid"); err != nil {
		t.Fatal(err)
	}
}
