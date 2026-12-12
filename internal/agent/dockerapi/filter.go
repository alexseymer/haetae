package dockerapi

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
)

// ErrCallNotAllowed is returned when a request is refused by the allowlist
// filter before it reaches the Docker socket.
var ErrCallNotAllowed = errors.New("dockerapi: call not allowed")

// CallNotAllowedError is the typed refusal from the HTTP transport filter.
type CallNotAllowedError struct {
	Method string
	Path   string
}

func (e *CallNotAllowedError) Error() string {
	return fmt.Sprintf("dockerapi: call not allowed: %s %s", e.Method, e.Path)
}

func (e *CallNotAllowedError) Is(target error) bool {
	return target == ErrCallNotAllowed
}

// refusedCalls counts Engine API requests refused by the allowlist filter.
var refusedCalls atomic.Uint64

// RefusedCalls returns how many requests the allowlist filter has refused
// since process start (or the last test reset).
func RefusedCalls() uint64 { return refusedCalls.Load() }

// resetRefusedCalls is for tests.
func resetRefusedCalls() { refusedCalls.Store(0) }

// allowTransport refuses any request outside AllowedCalls before the base
// RoundTripper dials the Docker socket.
type allowTransport struct {
	base http.RoundTripper
}

func (t *allowTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	path := ""
	if req.URL != nil {
		path = req.URL.Path // decoded; %2F in {id} becomes an extra segment and fails MatchAllowed
	}
	if _, ok := MatchAllowed(req.Method, path); !ok {
		err := &CallNotAllowedError{Method: req.Method, Path: path}
		refusedCalls.Add(1)
		slog.Warn("dockerapi: refused disallowed Engine API call",
			"method", req.Method,
			"path", path,
			"err", err.Error(),
			"refused_total", refusedCalls.Load(),
		)
		return nil, err
	}
	return t.base.RoundTrip(req)
}
