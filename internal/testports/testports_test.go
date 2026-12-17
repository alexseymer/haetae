package testports

import (
	"strings"
	"sync"
	"testing"
)

// TestNeverRepeats: a lookup right after another one must not return the same
// address. On the machine this was found on, about 1 in 9000 consecutive
// lookups did, which gave the web and the gateway listener of a test server
// the same port. 1000 lookups repeat with near certainty if the helper forgets (the first repeat came after about 80).
func TestNeverRepeats(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		a := Addr(t)
		if seen[a] {
			t.Fatalf("Addr returned %s a second time after %d lookups", a, i)
		}
		seen[a] = true
	}
}

func TestPortIsOnlyThePort(t *testing.T) {
	p := Port(t)
	if p == "" || strings.ContainsAny(p, ".:") {
		t.Fatalf("Port returned %q", p)
	}
}

func TestConcurrentLookupsAreDistinct(t *testing.T) {
	const n = 200
	var wg sync.WaitGroup
	got := make(chan string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got <- Addr(t)
		}()
	}
	wg.Wait()
	close(got)
	seen := map[string]bool{}
	for a := range got {
		if seen[a] {
			t.Fatalf("two concurrent lookups returned %s", a)
		}
		seen[a] = true
	}
}
