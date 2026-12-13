package dockerproxy

import (
	"net"
	"sync"
)

// limitedListener caps concurrent accepted connections with a semaphore.
// Extra connections block in Accept until a slot frees (same idea as
// golang.org/x/net/netutil.LimitListener, written here to avoid that dependency).
type limitedListener struct {
	net.Listener
	sem chan struct{}
}

func newLimitedListener(ln net.Listener, n int) net.Listener {
	if n <= 0 {
		return ln
	}
	return &limitedListener{Listener: ln, sem: make(chan struct{}, n)}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.sem <- struct{}{}
	return &limitedConn{Conn: c, sem: l.sem}, nil
}

type limitedConn struct {
	net.Conn
	sem     chan struct{}
	closeMu sync.Mutex
	closed  bool
}

func (c *limitedConn) Close() error {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	err := c.Conn.Close()
	<-c.sem
	return err
}
