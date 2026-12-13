package signal

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type slowHandler struct {
	started chan struct{}
	release chan struct{}
	mu      sync.Mutex
	texts   []string
}

func (h *slowHandler) HandleInboundText(_ context.Context, _, _, text string) (string, error) {
	h.mu.Lock()
	h.texts = append(h.texts, text)
	h.mu.Unlock()
	select {
	case h.started <- struct{}{}:
	default:
	}
	<-h.release
	return "", nil
}

func (h *slowHandler) HandleSignalKeyword(context.Context, string, string, string, string) (string, error) {
	return "", nil
}

type recordHandler struct {
	mu    sync.Mutex
	texts []string
}

func (h *recordHandler) HandleInboundText(_ context.Context, _, _, text string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.texts = append(h.texts, text)
	return "", nil
}

func (h *recordHandler) HandleSignalKeyword(context.Context, string, string, string, string) (string, error) {
	return "", nil
}

func TestReadSSE_CRLFAndMultilineData(t *testing.T) {
	h := &recordHandler{}
	c := &Channel{Handler: h}
	// Two data: lines join with \n into one JSON object (newline between tokens is valid).
	// Mix CRLF and lone CR line terminators.
	crlf := strings.Join([]string{
		"event: ignore",
		"id: 1",
		`data: {"envelope":{"source":"+1",`,
		`data: "dataMessage":{"message":"joined"}}}`,
		"",
	}, "\r\n")
	crOnly := ": keepalive\r" +
		`data: {"envelope":{"source":"+2","dataMessage":{"message":"cr only"}}}` + "\r" +
		"\r"
	body := io.NopCloser(strings.NewReader(crlf + "\r\n" + crOnly))
	if err := c.readSSE(context.Background(), body); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.texts) != 2 {
		t.Fatalf("texts=%v", h.texts)
	}
	if h.texts[0] != "joined" {
		t.Fatalf("multiline = %q", h.texts[0])
	}
	if h.texts[1] != "cr only" {
		t.Fatalf("cr line = %q", h.texts[1])
	}
}

func TestReadSSE_OversizedLineDropped(t *testing.T) {
	h := &recordHandler{}
	c := &Channel{Handler: h}
	huge := strings.Repeat("x", maxSSELineBytes+100)
	body := io.NopCloser(strings.NewReader(
		"data: " + huge + "\n\n" +
			"data: {\"envelope\":{\"source\":\"+3\",\"dataMessage\":{\"message\":\"ok\"}}}\n\n",
	))
	if err := c.readSSE(context.Background(), body); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(time.Second)
	for {
		h.mu.Lock()
		n := len(h.texts)
		got := append([]string(nil), h.texts...)
		h.mu.Unlock()
		if n >= 1 {
			if got[0] != "ok" {
				t.Fatalf("want ok after drop, got %#v", got)
			}
			return
		}
		select {
		case <-deadline:
			t.Fatalf("no message after oversized line, texts=%v", got)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestReadSSE_Non200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "nope", http.StatusBadGateway)
	}))
	t.Cleanup(srv.Close)
	c := &Channel{URL: srv.URL + "/api/v1/rpc", Client: srv.Client()}
	err := c.streamOnce(context.Background(), c.sseClient(), srv.URL+"/api/v1/events")
	if err == nil || !strings.Contains(err.Error(), "status 502") {
		t.Fatalf("err = %v", err)
	}
}

func TestReadSSE_SlowHandlerDoesNotBlockStream(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	h := &slowHandler{started: started, release: release}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/api/v1/events") {
			http.NotFound(w, r)
			return
		}
		flusher := w.(http.Flusher)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher.Flush()
		payload, _ := json.Marshal(map[string]any{
			"envelope": map[string]any{
				"source":      "+100",
				"dataMessage": map[string]any{"message": "slow"},
			},
		})
		fmt.Fprintf(w, "data: %s\n\n", payload)
		flusher.Flush()
		// Keepalives while the first handler is blocked prove the read loop advances.
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-tick.C:
				fmt.Fprintf(w, ": keepalive\n\n")
				flusher.Flush()
			}
		}
	}))
	t.Cleanup(srv.Close)

	c := &Channel{
		URL:     srv.URL + "/api/v1/rpc",
		Client:  srv.Client(),
		Handler: h,
	}
	c.startHandlerWorker(ctx)

	done := make(chan error, 1)
	go func() { done <- c.streamOnce(ctx, c.sseClient(), srv.URL+"/api/v1/events") }()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("first handler did not start")
	}
	base := c.linesRead.Load()
	deadline := time.After(2 * time.Second)
	for c.linesRead.Load() < base+3 {
		select {
		case <-deadline:
			close(release)
			cancel()
			t.Fatalf("read loop stalled while handler blocked; lines=%d base=%d", c.linesRead.Load(), base)
		case <-time.After(20 * time.Millisecond):
		}
	}
	close(release)
	cancel()
	<-done
}

func TestReadSSE_IdleWatchdog(t *testing.T) {
	var closed atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher := w.(http.Flusher)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher.Flush()
		_, _ = fmt.Fprintf(w, ": hi\n\n")
		flusher.Flush()
		<-r.Context().Done()
		closed.Store(true)
	}))
	t.Cleanup(srv.Close)

	c := &Channel{
		URL:         srv.URL + "/api/v1/rpc",
		Client:      srv.Client(),
		idleTimeout: 80 * time.Millisecond,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// The body close surfaces as a read error or a clean EOF; either is fine if the
	// watchdog fired, which the loop below checks.
	_ = c.streamOnce(ctx, c.sseClient(), srv.URL+"/api/v1/events")
	deadline := time.After(time.Second)
	for !closed.Load() {
		select {
		case <-deadline:
			t.Fatal("idle watchdog did not close the stream")
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func TestReadSSE_MessageAfterReconnect(t *testing.T) {
	h := &recordHandler{}
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		flusher := w.(http.Flusher)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher.Flush()
		if n == 1 {
			// First connection ends immediately (forces reconnect).
			return
		}
		payload, _ := json.Marshal(map[string]any{
			"envelope": map[string]any{
				"source":      "+9",
				"dataMessage": map[string]any{"message": "after-reconnect"},
			},
		})
		fmt.Fprintf(w, "data: %s\n\n", payload)
		flusher.Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)

	c := &Channel{URL: srv.URL + "/api/v1/rpc", Client: srv.Client(), Handler: h}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()

	deadline := time.After(5 * time.Second)
	for {
		h.mu.Lock()
		n := len(h.texts)
		got := append([]string(nil), h.texts...)
		h.mu.Unlock()
		if n >= 1 && got[0] == "after-reconnect" {
			cancel()
			<-done
			return
		}
		select {
		case <-deadline:
			cancel()
			<-done
			t.Fatalf("no message after reconnect; attempts=%d texts=%v", attempts.Load(), got)
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func TestInboundTextTruncatedToBodyLimit(t *testing.T) {
	h := &recordHandler{}
	c := &Channel{Handler: h}
	long := strings.Repeat("字", maxBodyRunes+50)
	raw, _ := json.Marshal(map[string]any{
		"envelope": map[string]any{
			"source":      "+1",
			"dataMessage": map[string]any{"message": long},
		},
	})
	c.handleReceive(context.Background(), raw)
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.texts) != 1 {
		t.Fatalf("texts=%v", h.texts)
	}
	if got := len([]rune(h.texts[0])); got != maxBodyRunes {
		t.Fatalf("rune len = %d, want %d", got, maxBodyRunes)
	}
}

func TestValidateURL(t *testing.T) {
	if err := ValidateURL("http://signal:8080/api/v1/rpc"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateURL("https://signal.example/api/v1/rpc"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateURL("ftp://x"); err == nil {
		t.Fatal("want error for ftp")
	}
	if err := ValidateURL("not-a-url"); err == nil {
		t.Fatal("want error")
	}
}

func TestEventsURLIncludesAccount(t *testing.T) {
	c := &Channel{URL: "http://signal:8080/api/v1/rpc", Account: "+15551234567"}
	got := c.eventsURL()
	want := "http://signal:8080/api/v1/events?account=%2B15551234567"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestRPCErrorBodyTruncated(t *testing.T) {
	big := strings.Repeat("e", 500)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, big, http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)
	c := &Channel{URL: srv.URL, Client: srv.Client()}
	_, err := c.rpc(context.Background(), "send", map[string]any{})
	if err == nil {
		t.Fatal("want error")
	}
	if len(err.Error()) > len("signal: HTTP 400: ")+maxHTTPErrBytes+20 {
		t.Fatalf("error too long: %d", len(err.Error()))
	}
	if strings.Count(err.Error(), "e") > maxHTTPErrBytes {
		t.Fatalf("body not cut: %q", err.Error())
	}
}
