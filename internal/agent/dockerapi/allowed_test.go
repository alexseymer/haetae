package dockerapi

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordedReq struct {
	Method string
	Path   string // URL.Path (no query)
}

// startRecordingServer is a fake Docker socket that records every request.
func startRecordingServer(t *testing.T, handle func(http.ResponseWriter, *http.Request)) (*Client, *[]recordedReq, *sync.Mutex) {
	t.Helper()
	var mu sync.Mutex
	var rec []recordedReq
	c := startUnixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		rec = append(rec, recordedReq{Method: r.Method, Path: r.URL.Path})
		mu.Unlock()
		handle(w, r)
	}))
	return c, &rec, &mu
}

// TestClientRequestsMatchAllowedCalls exercises every Client method that talks
// to the socket, records the HTTP requests, and fails if any request is outside
// AllowedCalls or if an AllowedCalls entry is never issued.
func TestClientRequestsMatchAllowedCalls(t *testing.T) {
	c, rec, mu := startRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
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
			// empty stream: Logs returns at EOF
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
		t.Fatalf("Version: %v", err)
	}
	if _, err := c.ListContainers(ctx, true); err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	if _, err := c.InspectContainer(ctx, "cid"); err != nil {
		t.Fatalf("InspectContainer: %v", err)
	}
	if _, err := c.Stats(ctx, "cid"); err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if _, err := c.InspectImage(ctx, "app:latest"); err != nil {
		t.Fatalf("InspectImage: %v", err)
	}
	if _, err := c.ListNetworks(ctx); err != nil {
		t.Fatalf("ListNetworks: %v", err)
	}
	if err := c.PullImage(ctx, "app:latest"); err != nil {
		t.Fatalf("PullImage: %v", err)
	}
	if err := c.RestartContainer(ctx, "0123456789ab"); err != nil {
		t.Fatalf("RestartContainer: %v", err)
	}

	logCtx, logCancel := context.WithCancel(ctx)
	logDone := make(chan error, 1)
	go func() {
		logDone <- c.Logs(logCtx, "cid", false, time.Time{}, func(LogLine) {})
	}()
	time.Sleep(20 * time.Millisecond)
	logCancel()
	select {
	case err := <-logDone:
		if err != nil {
			t.Fatalf("Logs: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Logs hung")
	}

	evCtx, evCancel := context.WithCancel(ctx)
	evDone := make(chan error, 1)
	go func() {
		evDone <- c.EventsFor(evCtx, []string{"container", "network"}, func(Event) {})
	}()
	time.Sleep(20 * time.Millisecond)
	evCancel()
	select {
	case err := <-evDone:
		if err != nil {
			t.Fatalf("EventsFor: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("EventsFor hung")
	}

	mu.Lock()
	got := append([]recordedReq(nil), (*rec)...)
	mu.Unlock()
	if len(got) == 0 {
		t.Fatal("no requests recorded")
	}

	hit := make([]bool, len(AllowedCalls))
	for _, r := range got {
		call, ok := MatchAllowed(r.Method, r.Path)
		if !ok {
			t.Errorf("request %s %s is not in AllowedCalls", r.Method, r.Path)
			continue
		}
		for i, c := range AllowedCalls {
			if c.Method == call.Method && c.Path == call.Path {
				hit[i] = true
			}
		}
	}
	for i, c := range AllowedCalls {
		if !hit[i] {
			t.Errorf("AllowedCalls entry never used: %s %s (%s)", c.Method, c.Path, c.Purpose)
		}
	}
}

func TestMatchAllowedRejectsUnknown(t *testing.T) {
	for _, tc := range []struct{ method, path string }{
		{http.MethodDelete, "/" + APIVersion + "/containers/cid"},
		{http.MethodPost, "/" + APIVersion + "/containers/create"},
		{http.MethodGet, "/" + APIVersion + "/info"},
		{http.MethodGet, "/" + APIVersion + "/networks/abc"}, // InspectNetwork: unused, not allowed
	} {
		if _, ok := MatchAllowed(tc.method, tc.path); ok {
			t.Errorf("MatchAllowed(%s %s) = true, want false", tc.method, tc.path)
		}
	}
}

const (
	allowedCallsBegin = "<!-- ALLOWED_CALLS_TABLE_BEGIN -->"
	allowedCallsEnd   = "<!-- ALLOWED_CALLS_TABLE_END -->"
)

// TestAllowedCallsDocTable fails when the fenced table in threat-model.md
// between the marker comments does not match AllowedCalls.
func TestAllowedCallsDocTable(t *testing.T) {
	path := findThreatModel(t)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	body := string(raw)
	start := strings.Index(body, allowedCallsBegin)
	end := strings.Index(body, allowedCallsEnd)
	if start < 0 || end < 0 || end <= start {
		t.Fatalf("%s: missing %s ... %s markers", path, allowedCallsBegin, allowedCallsEnd)
	}
	section := body[start+len(allowedCallsBegin) : end]
	rows := parseAllowedCallsTable(t, section)
	if len(rows) != len(AllowedCalls) {
		t.Fatalf("doc table has %d data rows, AllowedCalls has %d", len(rows), len(AllowedCalls))
	}
	for i, c := range AllowedCalls {
		r := rows[i]
		if r.Method != c.Method || r.Path != c.Path || r.Purpose != c.Purpose {
			t.Errorf("row %d: doc=(%q %q %q) go=(%q %q %q)", i,
				r.Method, r.Path, r.Purpose, c.Method, c.Path, c.Purpose)
		}
	}
}

func parseAllowedCallsTable(t *testing.T, section string) []AllowedCall {
	t.Helper()
	// Prefer a markdown table inside a fenced code block; also accept a bare table.
	fenceStart := strings.Index(section, "```")
	if fenceStart >= 0 {
		rest := section[fenceStart+3:]
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			rest = rest[nl+1:]
		}
		fenceEnd := strings.Index(rest, "```")
		if fenceEnd < 0 {
			t.Fatal("unclosed fenced table in threat-model.md")
		}
		section = rest[:fenceEnd]
	}

	var rows []AllowedCall
	sc := bufio.NewScanner(strings.NewReader(section))
	headerSeen := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.HasPrefix(line, "|") {
			continue
		}
		cells := splitTableRow(line)
		if len(cells) < 3 {
			continue
		}
		if !headerSeen {
			headerSeen = true
			continue
		}
		if isTableSep(cells) {
			continue
		}
		rows = append(rows, AllowedCall{
			Method:  cells[0],
			Path:    cells[1],
			Purpose: cells[2],
		})
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if !headerSeen {
		t.Fatal("no markdown table found between markers")
	}
	return rows
}

func splitTableRow(line string) []string {
	line = strings.Trim(line, "|")
	parts := strings.Split(line, "|")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		out = append(out, strings.TrimSpace(p))
	}
	return out
}

func isTableSep(cells []string) bool {
	for _, c := range cells {
		s := strings.TrimSpace(c)
		if s == "" {
			return false
		}
		for _, r := range s {
			if r != '-' && r != ':' {
				return false
			}
		}
	}
	return true
}

func findThreatModel(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		candidate := filepath.Join(dir, "docs", "contributors", "threat-model.md")
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			// repo root without the file yet
			return candidate
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not find docs/contributors/threat-model.md")
		}
		dir = parent
	}
}
