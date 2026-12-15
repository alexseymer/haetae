package dockerproxy

import (
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/alexseymer/haetae/internal/dockerallow"
)

const (
	maxLoggedPathBytes = 200
	refuseLogInterval  = 30 * time.Second
)

// Counters holds accepted/refused counts for one profile socket.
type Counters struct {
	Accepted atomic.Uint64
	Refused  atomic.Uint64
}

type refuseLogBucket struct {
	firstLogged bool
	suppressed  uint64
	lastLog     time.Time
}

type refuseLogger struct {
	profile dockerallow.Profile
	mu      sync.Mutex
	buckets map[string]*refuseLogBucket
	now     func() time.Time
	refused *atomic.Uint64
}

func newRefuseLogger(p dockerallow.Profile, refused *atomic.Uint64) *refuseLogger {
	return &refuseLogger{
		profile: p,
		buckets: make(map[string]*refuseLogBucket, len(p.Rules)+1),
		now:     time.Now,
		refused: refused,
	}
}

func truncateLoggedPath(path string) string {
	if len(path) <= maxLoggedPathBytes {
		return path
	}
	return path[:maxLoggedPathBytes]
}

// bucketCount returns the number of distinct refusal log buckets. For tests.
func (l *refuseLogger) bucketCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

func (l *refuseLogger) log(method, path string) {
	key := dockerallow.LogBucketKey(l.profile, method, path)
	now := l.now()
	loggedPath := truncateLoggedPath(path)
	total := uint64(0)
	if l.refused != nil {
		total = l.refused.Load()
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b == nil {
		b = &refuseLogBucket{}
		l.buckets[key] = b
	}

	if !b.firstLogged {
		b.firstLogged = true
		b.lastLog = now
		slog.Warn("haetae-dockerproxy: refused disallowed Engine API call",
			"profile", l.profile.Name,
			"method", method,
			"path", loggedPath,
			"path_pattern", key,
			"refused_total", total,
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
	slog.Warn("haetae-dockerproxy: refused disallowed Engine API call",
		"profile", l.profile.Name,
		"method", method,
		"path", loggedPath,
		"path_pattern", key,
		"suppressed", n,
		"refused_total", total,
	)
}
