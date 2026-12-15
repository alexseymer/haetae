package ntfy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/alexseymer/haetae/internal/chat"
	"github.com/alexseymer/haetae/internal/store"
	"github.com/google/uuid"
)

const testToken = "tk_test_0123456789abcdef"

type seenRequest struct {
	method string
	path   string
	header http.Header
	body   string
}

// receiver returns a server that records every request and answers with status.
func receiver(t *testing.T, status int) (*httptest.Server, *sync.Mutex, *[]seenRequest) {
	t.Helper()
	var mu sync.Mutex
	var seen []seenRequest
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, seenRequest{method: r.Method, path: r.URL.Path, header: r.Header.Clone(), body: string(b)})
		mu.Unlock()
		w.WriteHeader(status)
	}))
	t.Cleanup(ts.Close)
	return ts, &mu, &seen
}

func testMessage(kind string, body string) store.ChatMessage {
	return store.ChatMessage{
		ID:        uuid.New(),
		OrgID:     uuid.New(),
		Kind:      kind,
		Body:      body,
		CreatedAt: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC),
	}
}

func newChannel(t *testing.T, base, topic, token string) *Channel {
	t.Helper()
	c, err := New(Config{BaseURL: base, Topic: topic, Token: token})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSendPostsTextToTopic(t *testing.T) {
	ts, mu, seen := receiver(t, http.StatusOK)
	c := newChannel(t, ts.URL, "haetae-alerts", testToken)

	if err := c.Send(context.Background(), testMessage(store.KindIncident, "[HIGH] disk full"), nil); err != nil {
		t.Fatalf("send: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(*seen) != 1 {
		t.Fatalf("got %d requests", len(*seen))
	}
	r := (*seen)[0]
	if r.method != http.MethodPost || r.path != "/haetae-alerts" {
		t.Fatalf("request %s %s", r.method, r.path)
	}
	if r.body != "[HIGH] disk full" {
		t.Fatalf("body %q", r.body)
	}
	if got := r.header.Get("Title"); got != "Haetae" {
		t.Fatalf("title %q", got)
	}
	if got := r.header.Get("Tags"); got != "haetae" {
		t.Fatalf("tags %q", got)
	}
	if got := r.header.Get("Authorization"); got != "Bearer "+testToken {
		t.Fatalf("authorization header %q", got)
	}
}

func TestSendWithoutTokenSendsNoAuthorization(t *testing.T) {
	ts, mu, seen := receiver(t, http.StatusOK)
	c := newChannel(t, ts.URL, "haetae", "")
	if err := c.Send(context.Background(), testMessage(store.KindText, "hi"), nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if got := (*seen)[0].header.Get("Authorization"); got != "" {
		t.Fatalf("unexpected authorization %q", got)
	}
}

func TestPriorityFollowsKind(t *testing.T) {
	ts, mu, seen := receiver(t, http.StatusOK)
	c := newChannel(t, ts.URL, "haetae", "")
	ctx := context.Background()
	if err := c.Send(ctx, testMessage(store.KindIncident, "x"), nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Send(ctx, testMessage(store.KindDigest, "y"), nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if got := (*seen)[0].header.Get("Priority"); got != "high" {
		t.Fatalf("incident priority %q", got)
	}
	if got := (*seen)[1].header.Get("Priority"); got != "default" {
		t.Fatalf("digest priority %q", got)
	}
}

func TestLongTextIsCutOnRuneBoundary(t *testing.T) {
	ts, mu, seen := receiver(t, http.StatusOK)
	c := newChannel(t, ts.URL, "haetae", "")
	long := strings.Repeat("ä", 3000) // 6000 bytes
	if err := c.Send(context.Background(), testMessage(store.KindText, long), nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	body := (*seen)[0].body
	if len(body) > maxBodyBytes {
		t.Fatalf("body %d bytes, limit %d", len(body), maxBodyBytes)
	}
	if !utf8.ValidString(body) {
		t.Fatal("cut body is not valid UTF-8")
	}
	if !strings.HasSuffix(body, "…") {
		t.Fatalf("cut body has no ellipsis: %q", body[len(body)-10:])
	}
}

func TestNon2xxIsErrorWithoutToken(t *testing.T) {
	ts, _, _ := receiver(t, http.StatusUnauthorized)
	c := newChannel(t, ts.URL, "haetae", testToken)
	err := c.Send(context.Background(), testMessage(store.KindText, "x"), nil)
	if err == nil {
		t.Fatal("expected error on 401")
	}
	if strings.Contains(err.Error(), testToken) || strings.Contains(err.Error(), "haetae") {
		t.Fatalf("error leaks token or topic: %v", err)
	}
}

func TestNewValidatesTopic(t *testing.T) {
	for _, topic := range []string{"", "has space", "a/b", "ümlaut", strings.Repeat("a", 65)} {
		if _, err := New(Config{BaseURL: "https://ntfy.example.test", Topic: topic}); err == nil {
			t.Fatalf("topic %q must be rejected", topic)
		}
	}
	if _, err := New(Config{BaseURL: "https://ntfy.example.test", Topic: strings.Repeat("a", 64)}); err != nil {
		t.Fatalf("64-character topic: %v", err)
	}
}

func TestNewRejectsHTTPToPublicHost(t *testing.T) {
	if _, err := New(Config{BaseURL: "http://ntfy.example.test", Topic: "haetae"}); err == nil {
		t.Fatal("plain http to a public host must be rejected")
	}
	if _, err := New(Config{BaseURL: "ftp://ntfy.example.test", Topic: "haetae"}); err == nil {
		t.Fatal("non-http scheme must be rejected")
	}
	if _, err := New(Config{BaseURL: "", Topic: "haetae"}); err == nil {
		t.Fatal("empty base URL must be rejected")
	}
}

func TestNewAcceptsHTTPForLoopback(t *testing.T) {
	for _, base := range []string{"http://localhost:8080", "http://127.0.0.1:8080", "http://[::1]:8080"} {
		if _, err := New(Config{BaseURL: base, Topic: "haetae"}); err != nil {
			t.Fatalf("%s: %v", base, err)
		}
	}
	if _, err := New(Config{BaseURL: "https://ntfy.example.test", Topic: "haetae"}); err != nil {
		t.Fatalf("https: %v", err)
	}
}

func TestNameAndOrgLevel(t *testing.T) {
	c, err := New(Config{BaseURL: "https://ntfy.example.test", Topic: "haetae"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Name() != store.ChannelNtfy || !c.OrgLevel() {
		t.Fatalf("name %q orgLevel %v", c.Name(), c.OrgLevel())
	}
}

func TestRunReturnsOnCancel(t *testing.T) {
	c, err := New(Config{BaseURL: "https://ntfy.example.test", Topic: "haetae"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

var _ chat.Channel = (*Channel)(nil)
var _ chat.OrgChannel = (*Channel)(nil)
