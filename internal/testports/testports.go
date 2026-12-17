// Package testports hands out TCP ports for tests that start servers.
//
// A lookup opens a listener on port 0 and closes it again before its address
// is used, so the kernel may give the same port to the next lookup. A test
// that asks twice, once for a web port and once for a gateway port, then gives
// one address to two listeners and the second one fails to bind. Addr and Port
// never return an address twice in one process.
package testports

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
)

var (
	mu        sync.Mutex
	handedOut = map[string]bool{}
)

// Addr returns a free "127.0.0.1:port" that this process has not been given
// before. A port that another process takes between the lookup and its use is
// a window no helper can close; this only removes the repeat within a process.
func Addr(t testing.TB) string {
	t.Helper()
	for i := 0; i < 1000; i++ {
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		mu.Lock()
		fresh := !handedOut[addr]
		handedOut[addr] = true
		mu.Unlock()
		if fresh {
			return addr
		}
	}
	t.Fatal("testports: no free port that was not handed out before")
	return ""
}

// Port is Addr without the host: only the port number, as a string.
func Port(t testing.TB) string {
	t.Helper()
	a := Addr(t)
	return a[strings.LastIndex(a, ":")+1:]
}
