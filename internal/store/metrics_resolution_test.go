package store

import (
	"testing"
	"time"
)

// A shorter 1 minute retention must send older windows to the hourly table,
// not to an emptied 1 minute table.
func TestResolutionForRespectsConfiguredRollupRetention(t *testing.T) {
	t.Cleanup(func() { SetRollup1mRetention(Rollup1mRetention) })
	now := time.Now()
	from := now.Add(-10 * 24 * time.Hour)
	to := from.Add(3 * time.Hour)

	SetRollup1mRetention(30 * 24 * time.Hour)
	if got := ResolutionFor(now, from, to); got != Resolution1m {
		t.Fatalf("with 30 days kept, a 10-day-old short window reads %v, want 1m", got)
	}
	SetRollup1mRetention(7 * 24 * time.Hour)
	if got := ResolutionFor(now, from, to); got != Resolution1h {
		t.Fatalf("with 7 days kept, a 10-day-old window reads %v, want 1h", got)
	}
}
