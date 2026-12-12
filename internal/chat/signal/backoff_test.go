package signal

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A server that answers with an error, or that closes the stream at once, must
// not be hammered: reconnects wait and back off.
func TestEventStreamReconnectsWithBackoff(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"error status": func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusInternalServerError) },
		"closes at once": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
		},
	} {
		t.Run(name, func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				handler(w, r)
			}))
			defer srv.Close()
			c := &Channel{URL: srv.URL + "/api/v1/rpc"}
			ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
			defer cancel()
			_ = c.Run(ctx)
			// Waits of 1 s and 2 s: at most attempts at 0 s, 1 s and 3 s fit into 2.5 s.
			if n := hits.Load(); n > 3 {
				t.Fatalf("%d connection attempts in 2.5 s; the loop is not backing off", n)
			}
			if hits.Load() < 1 {
				t.Fatal("no attempt made")
			}
		})
	}
}
