package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alexseymer/haetae/internal/chat"
	"github.com/alexseymer/haetae/internal/store"
	"github.com/google/uuid"
)

const testSecret = "0123456789abcdef0123456789abcdef"

var fixedNow = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

func testMessage() store.ChatMessage {
	return store.ChatMessage{
		ID:        uuid.New(),
		OrgID:     uuid.New(),
		Kind:      store.KindIncident,
		Body:      "[HIGH] disk full",
		CreatedAt: fixedNow,
	}
}

// receiver returns a TLS server that records the last request body and
// answers with status. The returned client trusts the server and, like the
// production client, does not follow redirects.
func receiver(t *testing.T, status int, seen *[]*http.Request, bodies *[][]byte, mu *sync.Mutex) (*httptest.Server, *http.Client) {
	t.Helper()
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		*seen = append(*seen, r)
		*bodies = append(*bodies, b)
		mu.Unlock()
		if status >= 300 && status < 400 {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(ts.Close)
	cl := ts.Client()
	cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return ts, cl
}

func newChannel(t *testing.T, url string, cl *http.Client) *Channel {
	t.Helper()
	c, err := New(Config{URL: url, Secret: testSecret, Now: func() time.Time { return fixedNow }, Client: cl})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSendSignedJSON(t *testing.T) {
	var mu sync.Mutex
	var reqs []*http.Request
	var bodies [][]byte
	ts, cl := receiver(t, http.StatusNoContent, &reqs, &bodies, &mu)
	c := newChannel(t, ts.URL+"/hook/secret-path", cl)
	msg := testMessage()

	if err := c.Send(context.Background(), msg, nil); err != nil {
		t.Fatalf("send: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(reqs) != 1 {
		t.Fatalf("got %d requests", len(reqs))
	}
	r := reqs[0]
	body := bodies[0]
	if r.Method != http.MethodPost {
		t.Fatalf("method %s", r.Method)
	}
	if got := r.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("content type %q", got)
	}
	if got := r.Header.Get("User-Agent"); got != "haetae-webhook/1" {
		t.Fatalf("user agent %q", got)
	}
	stamp := r.Header.Get("X-Haetae-Timestamp")
	if stamp != "1797328800" {
		t.Fatalf("timestamp %q", stamp)
	}
	mac := hmac.New(sha256.New, []byte(testSecret))
	mac.Write([]byte(stamp + "." + string(body)))
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if got := r.Header.Get("X-Haetae-Signature"); got != want {
		t.Fatalf("signature %q, want %q", got, want)
	}

	var p map[string]any
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatal(err)
	}
	if p["version"] != float64(1) || p["message_id"] != msg.ID.String() ||
		p["org_id"] != msg.OrgID.String() || p["kind"] != store.KindIncident ||
		p["text"] != msg.Body || p["created_at"] == nil {
		t.Fatalf("payload %v", p)
	}
	if _, ok := p["actions"]; ok {
		t.Fatal("payload must not carry actions")
	}
}

func TestSendNon2xxIsError(t *testing.T) {
	var mu sync.Mutex
	var reqs []*http.Request
	var bodies [][]byte
	ts, cl := receiver(t, http.StatusInternalServerError, &reqs, &bodies, &mu)
	c := newChannel(t, ts.URL+"/hook/secret-path", cl)
	err := c.Send(context.Background(), testMessage(), nil)
	if err == nil {
		t.Fatal("expected error on 500")
	}
	if strings.Contains(err.Error(), "secret-path") {
		t.Fatalf("error leaks URL path: %v", err)
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	var mu sync.Mutex
	var reqs []*http.Request
	var bodies [][]byte
	ts, cl := receiver(t, http.StatusFound, &reqs, &bodies, &mu)
	c := newChannel(t, ts.URL+"/hook", cl)
	if err := c.Send(context.Background(), testMessage(), nil); err == nil {
		t.Fatal("a redirect must be an error, not followed")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(reqs) != 1 || reqs[0].URL.Path != "/hook" {
		t.Fatalf("redirect was followed: %d requests", len(reqs))
	}
}

func TestNewRejectsHTTP(t *testing.T) {
	if _, err := New(Config{URL: "http://hooks.example.test/x", Secret: testSecret}); err == nil {
		t.Fatal("plain http must be rejected")
	}
	if _, err := New(Config{URL: "", Secret: testSecret}); err == nil {
		t.Fatal("empty URL must be rejected")
	}
}

func TestNewRejectsShortSecret(t *testing.T) {
	if _, err := New(Config{URL: "https://hooks.example.test/x", Secret: "short"}); err == nil {
		t.Fatal("short secret must be rejected")
	}
}

func TestNewAcceptsValidConfig(t *testing.T) {
	c, err := New(Config{URL: "https://hooks.example.test/x", Secret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	if c.Name() != store.ChannelWebhook || !c.OrgLevel() {
		t.Fatalf("name %q orgLevel %v", c.Name(), c.OrgLevel())
	}
}

func TestRunReturnsOnCancel(t *testing.T) {
	c, err := New(Config{URL: "https://hooks.example.test/x", Secret: testSecret})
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
