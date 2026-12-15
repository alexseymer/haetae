package dockerproxy

import "net"

// RefuseBucketCount returns the number of distinct refusal log buckets for a
// profile. For tests that assert the flood stays bounded.
func (s *Server) RefuseBucketCount(profile string) int {
	if s == nil || s.refuseLoggers == nil {
		return 0
	}
	l := s.refuseLoggers[profile]
	if l == nil {
		return 0
	}
	return l.bucketCount()
}

// SetListenHook installs a callback invoked after each unix Listen and before
// chmod. For tests that observe bind-time socket mode.
func (s *Server) SetListenHook(fn func(sock string)) {
	s.listenHook = fn
}

// WithSocketUmaskForTest exposes withSocketUmask for umask unit tests.
func WithSocketUmaskForTest(fn func() error) error {
	return withSocketUmask(fn)
}

// MaxSmallBodyForTest exposes the request body bound.
func MaxSmallBodyForTest() int64 { return maxSmallBody }

// MaxConnsPerProfileForTest exposes the per-profile connection cap.
func MaxConnsPerProfileForTest() int { return maxConnsPerProfile }

// MaxHeaderBytesForTest exposes http.Server MaxHeaderBytes.
func MaxHeaderBytesForTest() int { return maxHeaderBytes }

// WrapLimitedListenerForTest wraps ln with the connection-cap semaphore.
func WrapLimitedListenerForTest(ln net.Listener, n int) net.Listener {
	return newLimitedListener(ln, n)
}
