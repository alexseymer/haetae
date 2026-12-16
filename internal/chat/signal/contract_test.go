package signal_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alexseymer/haetae/internal/chat/signal"
	"github.com/alexseymer/haetae/internal/store"
	"github.com/google/uuid"
)

// stubCLI implements the signal-cli HTTP surface the adapter uses:
// POST /api/v1/rpc (send, receive, listAccounts) and GET /api/v1/events (SSE receive).
type stubCLI struct {
	mu       sync.Mutex
	accounts []map[string]any
	inbox    []map[string]any // for JSON-RPC receive polling
	sent     []map[string]any
	methods  []string

	sseMu     sync.Mutex
	sseWait   chan struct{}
	sseEvents []string
	sseReady  chan struct{} // closed once per SSE accept (handshake for tests)
}

func newStubCLI() *stubCLI {
	return &stubCLI{
		sseWait:  make(chan struct{}),
		sseReady: make(chan struct{}, 1),
	}
}

func (s *stubCLI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/api/v1/events"):
		s.serveSSE(w, r)
	case r.Method == http.MethodPost && (strings.HasSuffix(r.URL.Path, "/api/v1/rpc") || r.URL.Path == "/"):
		s.serveRPC(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *stubCLI) serveRPC(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var req struct {
		JSONRPC string         `json:"jsonrpc"`
		Method  string         `json:"method"`
		Params  map[string]any `json:"params"`
		ID      any            `json:"id"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.methods = append(s.methods, req.Method)

	var result any
	switch req.Method {
	case "listAccounts":
		result = s.accounts
	case "send":
		s.sent = append(s.sent, req.Params)
		result = map[string]any{"timestamp": time.Now().UnixMilli()}
	case "receive":
		if len(s.inbox) == 0 {
			result = []any{}
		} else {
			result = s.inbox
			s.inbox = nil
		}
	default:
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"error":   map[string]any{"code": -32601, "message": "method not found: " + req.Method},
		})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      req.ID,
		"result":  result,
	})
}

func (s *stubCLI) serveSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "no flush", http.StatusInternalServerError)
		return
	}
	// This connection's wake-up channel exists before the test is told that the
	// stream is ready. A push after that signal then always closes the channel
	// this handler waits on. Creating it after the signal let a fast push close
	// the previous channel; the event stayed in sseEvents and Run never saw it.
	s.sseMu.Lock()
	s.sseWait = make(chan struct{})
	wait := s.sseWait
	s.sseMu.Unlock()

	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	select {
	case s.sseReady <- struct{}{}:
	default:
	}

	select {
	case <-r.Context().Done():
		return
	case <-wait:
	}

	s.sseMu.Lock()
	events := append([]string(nil), s.sseEvents...)
	s.sseEvents = nil
	s.sseMu.Unlock()

	for _, ev := range events {
		_, _ = fmt.Fprintf(w, "data: %s\n\n", ev)
		flusher.Flush()
	}
	// keep the stream open until the client cancels
	<-r.Context().Done()
}

func (s *stubCLI) pushSSE(data string) {
	s.sseMu.Lock()
	s.sseEvents = append(s.sseEvents, data)
	ch := s.sseWait
	s.sseMu.Unlock()
	select {
	case <-ch:
	default:
		close(ch)
	}
}

type captureHandler struct {
	mu   sync.Mutex
	text []string
}

func (h *captureHandler) HandleInboundText(_ context.Context, _, _, text string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.text = append(h.text, text)
	return "pong", nil
}

func (h *captureHandler) HandleSignalKeyword(_ context.Context, _, _, keyword, _ string) (string, error) {
	return "ok-" + keyword, nil
}

func TestContractRPCAndSSE(t *testing.T) {
	stub := newStubCLI()
	stub.accounts = []map[string]any{
		{"number": "+15550001111", "aci": "11111111-1111-4111-8111-111111111111"},
	}
	srv := httptest.NewServer(stub)
	t.Cleanup(srv.Close)

	h := &captureHandler{}
	ch := &signal.Channel{
		URL:     srv.URL + "/api/v1/rpc",
		Account: "+15550001111",
		Client:  srv.Client(),
		Handler: h,
	}

	ctx := context.Background()
	accts, err := ch.ListAccounts(ctx)
	if err != nil {
		t.Fatalf("ListAccounts: %v", err)
	}
	if len(accts) != 1 || accts[0].Number != "+15550001111" {
		t.Fatalf("ListAccounts = %#v", accts)
	}

	msg := store.ChatMessage{ID: uuid.New(), Body: "hello from haetae", Kind: store.KindText}
	acc := &store.ChatAccount{ExternalID: "+15550002222"}
	if err := ch.Send(ctx, msg, acc); err != nil {
		t.Fatalf("Send: %v", err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- ch.Run(runCtx) }()

	select {
	case <-stub.sseReady:
	case <-time.After(10 * time.Second): // the adapter reconnects with a backoff after a 500
		cancel()
		t.Fatal("timed out waiting for SSE connect")
	}
	payload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  "receive",
		"params": map[string]any{
			"envelope": map[string]any{
				"source": "+15550002222",
				"dataMessage": map[string]any{
					"message": "status please",
				},
			},
		},
	})
	stub.pushSSE(string(payload))

	deadline := time.After(10 * time.Second)
	for {
		h.mu.Lock()
		n := len(h.text)
		h.mu.Unlock()
		// The handler's reply is sent after it returns; cancel only once the
		// stub has seen both the account listing's send and the reply send.
		stub.mu.Lock()
		sent := len(stub.sent)
		stub.mu.Unlock()
		if n >= 1 && sent >= 2 {
			break
		}
		select {
		case <-deadline:
			cancel()
			t.Fatalf("timed out waiting for SSE inbound text and the reply (text=%d, sent=%d)", n, sent)
		case <-time.After(20 * time.Millisecond):
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop")
	}

	h.mu.Lock()
	if len(h.text) == 0 || h.text[0] != "status please" {
		h.mu.Unlock()
		t.Fatalf("inbound text = %#v", h.text)
	}
	h.mu.Unlock()

	stub.mu.Lock()
	defer stub.mu.Unlock()
	joined := strings.Join(stub.methods, ",")
	for _, want := range []string{"listAccounts", "send"} {
		if !strings.Contains(joined, want) {
			t.Errorf("methods %q missing %q", joined, want)
		}
	}
	if len(stub.sent) < 2 {
		t.Fatalf("expected send + reply send, sent=%d", len(stub.sent))
	}
	for i, params := range stub.sent {
		if params["account"] != "+15550001111" {
			t.Errorf("sent[%d] missing account: %#v", i, params)
		}
	}
}

func TestContractPollReceive(t *testing.T) {
	stub := newStubCLI()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Plain URL (no /api/v1/rpc) → adapter polls receive.
		stub.serveRPC(w, r)
	}))
	t.Cleanup(srv.Close)

	h := &captureHandler{}
	ch := &signal.Channel{URL: srv.URL, Client: srv.Client(), Handler: h}

	stub.mu.Lock()
	stub.inbox = []map[string]any{{
		"envelope": map[string]any{
			"source":      "+15550003333",
			"dataMessage": map[string]any{"message": "ping"},
		},
	}}
	stub.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ch.Run(ctx) }()

	deadline := time.After(2 * time.Second)
	for {
		h.mu.Lock()
		n := len(h.text)
		h.mu.Unlock()
		if n >= 1 {
			break
		}
		select {
		case <-deadline:
			cancel()
			t.Fatal("timed out waiting for polled receive")
		case <-time.After(20 * time.Millisecond):
		}
	}
	cancel()
	<-done

	stub.mu.Lock()
	defer stub.mu.Unlock()
	if !strings.Contains(strings.Join(stub.methods, ","), "receive") {
		t.Fatalf("expected receive poll, methods=%v", stub.methods)
	}
}
