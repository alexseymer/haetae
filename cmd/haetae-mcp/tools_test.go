package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	testToken = "hae_testtoken"
	hostID    = "550e8400-e29b-41d4-a716-446655440000"
)

func TestToolsREST(t *testing.T) {
	fake := &fakeAPI{body: `{"ok":true}`}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	if _, err := validateBaseURL(srv.URL); err != nil {
		t.Fatalf("httptest URL rejected: %v", err)
	}

	session := testSession(t, srv.URL, testToken)

	res := callTool(t, session, "list_hosts", nil)
	if res.IsError {
		t.Fatalf("list_hosts error: %s", textOf(t, res))
	}
	if textOf(t, res) != fake.body {
		t.Fatalf("list_hosts body %q", textOf(t, res))
	}
	assertHit(t, fake.last(), http.MethodGet, "/api/hosts", "", testToken)

	res = callTool(t, session, "get_host", map[string]any{"host_id": strings.ToUpper(hostID)})
	if res.IsError {
		t.Fatalf("get_host error: %s", textOf(t, res))
	}
	assertHit(t, fake.last(), http.MethodGet, "/api/hosts/"+hostID, "", testToken)

	before := fake.len()
	res = callTool(t, session, "get_host", map[string]any{"host_id": "not-a-uuid"})
	if !res.IsError {
		t.Fatal("bad UUID succeeded")
	}
	if fake.len() != before {
		t.Fatal("bad UUID sent a request")
	}
	res = callTool(t, session, "get_host", map[string]any{"host_id": "../x"})
	if !res.IsError || fake.len() != before {
		t.Fatal("path-like host id sent a request or succeeded")
	}

	res = callTool(t, session, "list_incidents", nil)
	if res.IsError {
		t.Fatalf("list_incidents: %s", textOf(t, res))
	}
	assertHit(t, fake.last(), http.MethodGet, "/api/incidents", "", testToken)

	res = callTool(t, session, "list_alerts", nil)
	if res.IsError {
		t.Fatalf("list_alerts: %s", textOf(t, res))
	}
	assertHit(t, fake.last(), http.MethodGet, "/api/alerts", "", testToken)

	since := "2026-12-16T00:00:00Z"
	res = callTool(t, session, "get_changes", map[string]any{"host_id": hostID, "since": since})
	if res.IsError {
		t.Fatalf("get_changes: %s", textOf(t, res))
	}
	assertHit(t, fake.last(), http.MethodGet, "/api/hosts/"+hostID+"/changes", since, testToken)

	before = fake.len()
	res = callTool(t, session, "get_changes", map[string]any{"host_id": hostID, "since": "yesterday"})
	if !res.IsError || fake.len() != before {
		t.Fatal("bad since sent a request or succeeded")
	}
	res = callTool(t, session, "get_changes", map[string]any{"host_id": "nope"})
	if !res.IsError || fake.len() != before {
		t.Fatal("bad changes host id sent a request or succeeded")
	}

	res = callTool(t, session, "get_changes", map[string]any{"host_id": hostID})
	if res.IsError {
		t.Fatalf("get_changes without since: %s", textOf(t, res))
	}
	assertHit(t, fake.last(), http.MethodGet, "/api/hosts/"+hostID+"/changes", "", testToken)

	res = callTool(t, session, "list_image_updates", map[string]any{"host_id": hostID})
	if res.IsError {
		t.Fatalf("list_image_updates: %s", textOf(t, res))
	}
	assertHit(t, fake.last(), http.MethodGet, "/api/hosts/"+hostID+"/image-updates", "", testToken)

	fake.setMode("forbidden")
	res = callTool(t, session, "list_hosts", nil)
	if !res.IsError {
		t.Fatal("403 was not a tool error")
	}
	if textOf(t, res) != "wrong scope" {
		t.Fatalf("403 message %q", textOf(t, res))
	}
	fake.setMode("forbidden-token")
	res = callTool(t, session, "list_hosts", nil)
	if !res.IsError || strings.Contains(textOf(t, res), testToken) {
		t.Fatal("403 tool error contained the token")
	}
	if textOf(t, res) != "nope [redacted]" {
		t.Fatalf("redacted 403 message %q", textOf(t, res))
	}

	fake.setMode("exact")
	res = callTool(t, session, "list_hosts", nil)
	if res.IsError || len(textOf(t, res)) != maxResponseBytes {
		t.Fatalf("1 MiB body: error=%v len=%d", res.IsError, len(textOf(t, res)))
	}

	fake.setMode("huge")
	res = callTool(t, session, "list_hosts", nil)
	if !res.IsError {
		t.Fatal("oversized body succeeded")
	}
	if textOf(t, res) != "response too large" {
		t.Fatalf("oversized message %q", textOf(t, res))
	}

	for _, hit := range fake.snapshot() {
		if hit.method != http.MethodGet {
			t.Fatalf("write method %s %s", hit.method, hit.path)
		}
	}
}

func TestListTools(t *testing.T) {
	session := testSession(t, "http://127.0.0.1", testToken)
	listed, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, tool := range listed.Tools {
		got[tool.Name] = true
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
			t.Fatalf("%s is not marked read-only", tool.Name)
		}
	}
	want := []string{
		"list_hosts",
		"get_host",
		"list_incidents",
		"list_alerts",
		"get_changes",
		"list_image_updates",
	}
	if len(listed.Tools) != len(want) {
		t.Fatalf("tool count %d", len(listed.Tools))
	}
	for _, name := range want {
		if !got[name] {
			t.Fatalf("missing tool %s", name)
		}
	}
}

func TestValidateBaseURL(t *testing.T) {
	ok := []string{
		"https://haetae.example.com",
		"https://haetae.example.com/",
		"https://haetae.example.com:443",
		"http://127.0.0.1",
		"http://127.0.0.1:8080",
		"http://localhost",
		"http://localhost:9",
		"HTTP://LocalHost",
	}
	for _, raw := range ok {
		if _, err := validateBaseURL(raw); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
	bad := []string{
		"",
		"http://example.com",
		"http://127.0.0.1.example.com",
		"http://[::1]",
		"https://user:pass@haetae.example.com",
		"https://haetae.example.com/api",
		"https://haetae.example.com?x=1",
		"ftp://haetae.example.com",
	}
	for _, raw := range bad {
		if _, err := validateBaseURL(raw); err == nil {
			t.Errorf("%s: want error", raw)
		}
	}
}

func TestRunRejectsConfigWithoutPrintingToken(t *testing.T) {
	secret := "not-a-haetae-token"
	var buf bytes.Buffer
	code := run(t.Context(), func(key string) string {
		switch key {
		case "HAETAE_URL":
			return "https://haetae.example.com"
		case "HAETAE_TOKEN":
			return secret
		default:
			return ""
		}
	}, &buf)
	if code != 2 {
		t.Fatalf("exit %d, stderr %q", code, buf.String())
	}
	if strings.Contains(buf.String(), secret) {
		t.Fatal("stderr contained the token")
	}
	if !strings.Contains(buf.String(), "HAETAE_TOKEN must start with hae_") {
		t.Fatalf("stderr %q", buf.String())
	}

	buf.Reset()
	code = run(t.Context(), func(string) string { return "" }, &buf)
	if code != 2 || strings.Contains(buf.String(), secret) {
		t.Fatalf("missing config: exit %d", code)
	}

	buf.Reset()
	code = run(t.Context(), func(key string) string {
		switch key {
		case "HAETAE_URL":
			return "http://example.com"
		case "HAETAE_TOKEN":
			return testToken
		default:
			return ""
		}
	}, &buf)
	if code != 2 || strings.Contains(buf.String(), testToken) {
		t.Fatal("invalid URL leaked the token or did not exit 2")
	}
}

func TestRunRejectsCAFile(t *testing.T) {
	var buf bytes.Buffer
	code := run(t.Context(), func(key string) string {
		switch key {
		case "HAETAE_URL":
			return "https://haetae.example.com"
		case "HAETAE_TOKEN":
			return testToken
		case "HAETAE_CA_FILE":
			return t.TempDir() + "/missing.pem"
		default:
			return ""
		}
	}, &buf)
	if code != 2 {
		t.Fatalf("exit %d", code)
	}
	if strings.Contains(buf.String(), testToken) {
		t.Fatal("stderr contained the token")
	}

	path := t.TempDir() + "/ca.pem"
	if err := os.WriteFile(path, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	code = run(t.Context(), func(key string) string {
		switch key {
		case "HAETAE_URL":
			return "https://haetae.example.com"
		case "HAETAE_TOKEN":
			return testToken
		case "HAETAE_CA_FILE":
			return path
		default:
			return ""
		}
	}, &buf)
	if code != 2 || strings.Contains(buf.String(), testToken) {
		t.Fatal("bad CA file leaked the token or did not exit 2")
	}
}

func TestHTTPClientTimeout(t *testing.T) {
	client, err := newHTTPClient("")
	if err != nil {
		t.Fatal(err)
	}
	if client.Timeout != 30*time.Second {
		t.Fatalf("timeout %s", client.Timeout)
	}
}

// TestRedirectIsNotFollowed: a server that answers with a redirect must not
// make the tool fetch another URL or return that URL's body. The redirect
// target is a second server on 127.0.0.1 so a followed redirect would reach it.
func TestRedirectIsNotFollowed(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		_, _ = w.Write([]byte(`{"secret":"from the redirect target"}`))
	}))
	t.Cleanup(target.Close)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/api/hosts", http.StatusFound)
	}))
	t.Cleanup(origin.Close)

	session := testSession(t, origin.URL, testToken)
	res := callTool(t, session, "list_hosts", nil)
	if !res.IsError {
		t.Fatalf("a redirect was not a tool error: %s", textOf(t, res))
	}
	if got := targetHits.Load(); got != 0 {
		t.Fatalf("the redirect target was requested %d times", got)
	}
	text := textOf(t, res)
	if strings.Contains(text, "redirect target") || strings.Contains(text, testToken) {
		t.Fatalf("tool error leaked content: %q", text)
	}
}

// TestSuccessBodyDoesNotCarryTheToken: if the server ever echoed the token
// in an answer, the tool result must not pass it on to the AI client.
func TestSuccessBodyDoesNotCarryTheToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"echo":"` + testToken + `"}`))
	}))
	t.Cleanup(srv.Close)
	res := callTool(t, testSession(t, srv.URL, testToken), "list_hosts", nil)
	if res.IsError {
		t.Fatalf("tool error: %s", textOf(t, res))
	}
	if text := textOf(t, res); strings.Contains(text, testToken) || !strings.Contains(text, "[redacted]") {
		t.Fatalf("body %q", text)
	}
}

type hit struct {
	method string
	path   string
	since  string
	auth   string
}

type fakeAPI struct {
	mu   sync.Mutex
	hits []hit
	mode string
	body string
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.hits = append(f.hits, hit{
		method: r.Method,
		path:   r.URL.Path,
		since:  r.URL.Query().Get("since"),
		auth:   r.Header.Get("Authorization"),
	})
	mode := f.mode
	body := f.body
	f.mu.Unlock()

	switch mode {
	case "forbidden":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"wrong scope"}`))
	case "forbidden-token":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"nope `+testToken+`"}`)
	case "exact":
		_, _ = w.Write(bytes.Repeat([]byte("a"), maxResponseBytes))
	case "huge":
		_, _ = w.Write(bytes.Repeat([]byte("b"), maxResponseBytes+1))
	default:
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}
}

func (f *fakeAPI) setMode(mode string) {
	f.mu.Lock()
	f.mode = mode
	f.mu.Unlock()
}

func (f *fakeAPI) last() hit {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[len(f.hits)-1]
}

func (f *fakeAPI) len() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.hits)
}

func (f *fakeAPI) snapshot() []hit {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]hit, len(f.hits))
	copy(out, f.hits)
	return out
}

func assertHit(t *testing.T, got hit, method, path, since, token string) {
	t.Helper()
	if got.method != method || got.path != path || got.since != since {
		t.Fatalf("request %s %s since %q, want %s %s since %q", got.method, got.path, got.since, method, path, since)
	}
	if got.auth != "Bearer "+token {
		t.Fatal("bearer header mismatch")
	}
}

func testSession(t *testing.T, baseURL, token string) *mcp.ClientSession {
	t.Helper()
	base, err := validateBaseURL(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	client, err := newHTTPClient("")
	if err != nil {
		t.Fatal(err)
	}
	server := newMCPServer(base, token, client, "test")
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	if _, err := server.Connect(t.Context(), serverTransport, nil); err != nil {
		t.Fatal(err)
	}
	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "test"}, nil)
	session, err := mcpClient.Connect(t.Context(), clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func callTool(t *testing.T, session *mcp.ClientSession, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      name,
		Arguments: args,
	})
	if err != nil {
		t.Fatalf("call %s: %v", name, err)
	}
	return res
}

func textOf(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if len(res.Content) == 0 {
		t.Fatal("no content")
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("content %T", res.Content[0])
	}
	return text.Text
}
