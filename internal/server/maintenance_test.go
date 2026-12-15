package server

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"
)

// fakeMaintainer records the retention calls maintainOnce makes.
type fakeMaintainer struct {
	outboundDays []int
}

func (f *fakeMaintainer) EnsurePartitions(context.Context, time.Time) error { return nil }
func (f *fakeMaintainer) DropExpiredPartitions(context.Context, time.Time, time.Duration) (int, error) {
	return 0, nil
}
func (f *fakeMaintainer) Rollup(context.Context, time.Time) error       { return nil }
func (f *fakeMaintainer) PruneRollups(context.Context, time.Time) error { return nil }
func (f *fakeMaintainer) PruneLogs(context.Context, time.Time, time.Duration, time.Duration) error {
	return nil
}
func (f *fakeMaintainer) PruneSessions(context.Context, time.Time) error { return nil }
func (f *fakeMaintainer) ExpireStaleDeploys(context.Context, time.Time, time.Duration) (int, error) {
	return 0, nil
}
func (f *fakeMaintainer) PruneDeploys(context.Context) error { return nil }
func (f *fakeMaintainer) PurgeOutboundOlderThan(_ context.Context, days int) (int64, error) {
	f.outboundDays = append(f.outboundDays, days)
	return 0, nil
}

func TestMaintainOncePurgesOutbound(t *testing.T) {
	f := &fakeMaintainer{}
	maintainOnce(context.Background(), f, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if len(f.outboundDays) != 1 || f.outboundDays[0] != 30 {
		t.Fatalf("PurgeOutboundOlderThan calls = %v, want one call with 30", f.outboundDays)
	}
}
