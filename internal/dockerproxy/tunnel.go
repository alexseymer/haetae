package dockerproxy

import (
	"net"
	"sync"
	"time"
)

const (
	tunnelIdleTimeout = 10 * time.Minute
	tunnelMaxLifetime = time.Hour
)

// boundedConn enforces an idle deadline (reset on Read/Write) and a maximum
// lifetime for upgrade tunnels.
type boundedConn struct {
	net.Conn
	idle    time.Duration
	expires time.Time
}

func newBoundedConn(c net.Conn, idle, maxLifetime time.Duration) *boundedConn {
	return &boundedConn{
		Conn:    c,
		idle:    idle,
		expires: time.Now().Add(maxLifetime),
	}
}

func (c *boundedConn) refresh() error {
	if time.Now().After(c.expires) {
		_ = c.Close()
		return net.ErrClosed
	}
	return c.SetDeadline(time.Now().Add(c.idle))
}

func (c *boundedConn) Read(b []byte) (int, error) {
	if err := c.refresh(); err != nil {
		return 0, err
	}
	return c.Conn.Read(b)
}

func (c *boundedConn) Write(b []byte) (int, error) {
	if err := c.refresh(); err != nil {
		return 0, err
	}
	return c.Conn.Write(b)
}

// umaskMu guards process-wide umask changes around Listen.
var umaskMu sync.Mutex

// withSocketUmask runs fn with process umask 0117 so newly bound unix sockets
// are never created wider than 0660, then restores the previous umask.
func withSocketUmask(fn func() error) error {
	umaskMu.Lock()
	defer umaskMu.Unlock()
	old := setUmask(0o117)
	defer setUmask(old)
	return fn()
}
