package dockerapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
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

func TestMatchAllowedAcceptsImageDigestRef(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, ref := range []string{
		"repo@" + digest,
		"ghcr.io/org/app@" + digest,
		"app:1.2.3@" + digest,
	} {
		path := "/" + APIVersion + "/images/" + ref + "/json"
		if _, ok := MatchAllowed(http.MethodGet, path); !ok {
			t.Fatalf("MatchAllowed GET %s = false, want true", path)
		}
	}
}

func TestMatchAllowedRejectsAtInContainerID(t *testing.T) {
	digest := "sha256:" + strings.Repeat("b", 64)
	for _, id := range []string{
		"abcd@" + digest,
		"mycontainer@sha256:" + strings.Repeat("c", 64),
		"name@evil",
	} {
		path := "/" + APIVersion + "/containers/" + id + "/json"
		if _, ok := MatchAllowed(http.MethodGet, path); ok {
			t.Fatalf("MatchAllowed GET %s = true, want false (@ not allowed in container id)", path)
		}
	}
}

func TestMatchAllowedRejectsLowercaseMethod(t *testing.T) {
	path := "/" + APIVersion + "/version"
	if _, ok := MatchAllowed("get", path); ok {
		t.Fatal(`MatchAllowed("get", /version) = true, want false (exact method)`)
	}
	if _, ok := MatchAllowed(http.MethodGet, path); !ok {
		t.Fatal("MatchAllowed GET /version = false, want true")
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

func TestTransportRefusesOpaqueAndFragment(t *testing.T) {
	var hits atomic.Uint64
	c := startUnixServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hits.Add(1)
	}))
	resetRefusedCalls()

	for _, tc := range []struct {
		name string
		mut  func(*http.Request)
	}{
		{"opaque", func(r *http.Request) { r.URL.Opaque = "//docker/v1.41/version" }},
		{"fragment", func(r *http.Request) { r.URL.Fragment = "x" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, c.base+"/version", nil)
			if err != nil {
				t.Fatal(err)
			}
			tc.mut(req)
			resp, err := c.http.Do(req)
			if resp != nil {
				_ = resp.Body.Close()
				t.Fatalf("unexpected response status %d", resp.StatusCode)
			}
			if !errors.Is(err, ErrCallNotAllowed) {
				t.Fatalf("err = %v, want ErrCallNotAllowed", err)
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatalf("socket received %d requests", hits.Load())
	}
}

func TestTransportRefusesLowercaseMethod(t *testing.T) {
	var hits atomic.Uint64
	c := startUnixServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hits.Add(1)
	}))
	resetRefusedCalls()
	req, err := http.NewRequestWithContext(context.Background(), "get", c.base+"/version", nil)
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
	if hits.Load() != 0 {
		t.Fatalf("socket received %d requests", hits.Load())
	}
}

func TestRefusalLoggingRateLimitAndPathTruncation(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	base := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	var clock atomic.Int64
	clock.Store(base.UnixNano())
	prevNow := refuseNow
	refuseNow = func() time.Time { return time.Unix(0, clock.Load()) }
	t.Cleanup(func() { refuseNow = prevNow })

	resetRefusedCalls()
	longPath := "/info/" + strings.Repeat("p", 300)

	// First refusal for "other": one log line.
	logRefusal(http.MethodGet, longPath, &CallNotAllowedError{Method: http.MethodGet, Path: longPath})
	first := buf.String()
	if strings.Count(first, "dockerapi: refused disallowed Engine API call") != 1 {
		t.Fatalf("first log count = %d, want 1; got %q", strings.Count(first, "dockerapi: refused"), first)
	}
	trunc := truncateLoggedPath(longPath)
	if len(trunc) != maxLoggedPathBytes {
		t.Fatalf("truncateLoggedPath len = %d, want %d", len(trunc), maxLoggedPathBytes)
	}
	// slog text handler emits path=<value>; value must be the truncated form.
	if !strings.Contains(first, "path="+trunc) {
		t.Fatalf("expected path=%s in log: %q", trunc, first)
	}
	if strings.Contains(first, "path="+longPath) {
		t.Fatalf("full path must not appear as path= attribute: %q", first)
	}

	buf.Reset()
	// Immediate retries: suppressed, no new log.
	for i := 0; i < 5; i++ {
		logRefusal(http.MethodGet, longPath, &CallNotAllowedError{Method: http.MethodGet, Path: longPath})
	}
	if buf.Len() != 0 {
		t.Fatalf("expected no log within 30s window, got %q", buf.String())
	}

	// Advance past 30s: one summary line with suppressed count.
	clock.Store(base.Add(31 * time.Second).UnixNano())
	logRefusal(http.MethodGet, longPath, &CallNotAllowedError{Method: http.MethodGet, Path: longPath})
	second := buf.String()
	if strings.Count(second, "dockerapi: refused disallowed Engine API call") != 1 {
		t.Fatalf("summary log count = %d, want 1; got %q", strings.Count(second, "dockerapi: refused"), second)
	}
	if !strings.Contains(second, "suppressed=") {
		t.Fatalf("summary missing suppressed count: %q", second)
	}

	buf.Reset()
	// Different AllowedCalls pattern bucket: first log again.
	badID := "/containers/bad@id/json"
	logRefusal(http.MethodGet, badID, &CallNotAllowedError{Method: http.MethodGet, Path: badID})
	if strings.Count(buf.String(), "dockerapi: refused disallowed Engine API call") != 1 {
		t.Fatalf("expected first log for pattern bucket, got %q", buf.String())
	}
	if !strings.Contains(buf.String(), "path_pattern=") {
		t.Fatalf("expected path_pattern in log: %q", buf.String())
	}
}

func TestRefuseLogKeyBounded(t *testing.T) {
	ensureCompiled()
	keys := map[string]struct{}{}
	for _, c := range AllowedCalls {
		keys[refuseLogKey(c.Method, c.Path)] = struct{}{}
		keys[refuseLogKey(c.Method, "/"+APIVersion+c.Path)] = struct{}{}
	}
	keys[refuseLogKey(http.MethodGet, "/info")] = struct{}{}
	keys[refuseLogKey(http.MethodDelete, "/containers/abcdef123456/json")] = struct{}{}
	keys[refuseLogKey("get", "/version")] = struct{}{}
	if _, ok := keys["other"]; !ok {
		t.Fatal(`expected "other" bucket for unmatched paths`)
	}
	for k := range keys {
		if k != "other" && !strings.Contains(k, "/") && k != "" {
			// pattern keys look like "GET /version"
			continue
		}
		if strings.Contains(k, "abcdef") || strings.Contains(k, "info") {
			t.Fatalf("key %q must not embed raw path", k)
		}
	}
	if len(keys) > len(AllowedCalls)+1 {
		t.Fatalf("key space size %d > AllowedCalls+1 (%d)", len(keys), len(AllowedCalls)+1)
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
