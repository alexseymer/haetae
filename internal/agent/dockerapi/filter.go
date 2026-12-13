package dockerapi

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/alexseymer/haetae/internal/dockerallow"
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

const (
	maxLoggedPathBytes = 200
	refuseLogInterval  = 30 * time.Second
)

// refusedCalls counts Engine API requests refused by the allowlist filter.
var refusedCalls atomic.Uint64

// RefusedCalls returns how many requests the allowlist filter has refused
// since process start (or the last test reset).
func RefusedCalls() uint64 { return refusedCalls.Load() }

// resetRefusedCalls is for tests.
func resetRefusedCalls() {
	refusedCalls.Store(0)
	resetRefuseLog()
}

// refuseLogBucket rate-limits refusal logs for one bounded key.
type refuseLogBucket struct {
	firstLogged bool
	suppressed  uint64
	lastLog     time.Time
}

var (
	refuseLogMu      sync.Mutex
	refuseLogBuckets map[string]*refuseLogBucket
	// refuseNow is overridden in tests.
	refuseNow = time.Now
)

func resetRefuseLog() {
	refuseLogMu.Lock()
	refuseLogBuckets = nil
	refuseLogMu.Unlock()
}

func refuseLogKey(method, path string) string {
	return dockerallow.LogBucketKey(dockerallow.Agent, method, path)
}

func truncateLoggedPath(path string) string {
	if len(path) <= maxLoggedPathBytes {
		return path
	}
	return path[:maxLoggedPathBytes]
}

func logRefusal(method, path string, err error) {
	key := refuseLogKey(method, path)
	now := refuseNow()
	loggedPath := truncateLoggedPath(path)

	refuseLogMu.Lock()
	defer refuseLogMu.Unlock()
	if refuseLogBuckets == nil {
		refuseLogBuckets = make(map[string]*refuseLogBucket, len(AllowedCalls)+1)
	}
	b := refuseLogBuckets[key]
	if b == nil {
		b = &refuseLogBucket{}
		refuseLogBuckets[key] = b
	}

	// Log a truncated path in both path= and err= so neither attribute is unbounded.
	logErr := err.Error()
	var ce *CallNotAllowedError
	if errors.As(err, &ce) {
		logErr = (&CallNotAllowedError{Method: ce.Method, Path: loggedPath}).Error()
	}

	if !b.firstLogged {
		b.firstLogged = true
		b.lastLog = now
		slog.Warn("dockerapi: refused disallowed Engine API call",
			"method", method,
			"path", loggedPath,
			"path_pattern", key,
			"err", logErr,
			"refused_total", refusedCalls.Load(),
		)
		return
	}

	b.suppressed++
	if now.Sub(b.lastLog) < refuseLogInterval {
		return
	}
	n := b.suppressed
	b.suppressed = 0
	b.lastLog = now
	slog.Warn("dockerapi: refused disallowed Engine API call",
		"method", method,
		"path", loggedPath,
		"path_pattern", key,
		"suppressed", n,
		"err", logErr,
		"refused_total", refusedCalls.Load(),
	)
}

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
	if _, ok := dockerallow.MatchURL(dockerallow.Agent, req.Method, req.URL); !ok {
		err := &CallNotAllowedError{Method: req.Method, Path: path}
		refusedCalls.Add(1)
		logRefusal(req.Method, path, err)
		return nil, err
	}
	return t.base.RoundTrip(req)
}
