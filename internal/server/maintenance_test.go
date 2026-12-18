package server

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/store"
)

// fakeMaintainer records the retention calls maintainOnce makes.
type fakeMaintainer struct {
	outboundDays  []int
	logWindows    [][2]time.Duration
	rollupWindows [][2]time.Duration
	staleAges     []time.Duration
	staleScoped   bool
}

func (f *fakeMaintainer) EnsurePartitions(context.Context, time.Time) error { return nil }
func (f *fakeMaintainer) DropExpiredPartitions(context.Context, time.Time, time.Duration) (int, error) {
	return 0, nil
}
func (f *fakeMaintainer) Rollup(context.Context, time.Time) error { return nil }
func (f *fakeMaintainer) PruneRollupsWithin(_ context.Context, _ time.Time, keep1m, keep1h time.Duration) error {
	f.rollupWindows = append(f.rollupWindows, [2]time.Duration{keep1m, keep1h})
	return nil
}
func (f *fakeMaintainer) PruneLogs(_ context.Context, _ time.Time, events, templates time.Duration) error {
	f.logWindows = append(f.logWindows, [2]time.Duration{events, templates})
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
func (f *fakeMaintainer) MarkStaleUpdateRuns(_ context.Context, orgID, hostID uuid.UUID, _ time.Time, olderThan time.Duration) ([]store.UpdateRun, error) {
	if orgID != uuid.Nil || hostID != uuid.Nil {
		f.staleScoped = true
	}
	f.staleAges = append(f.staleAges, olderThan)
	return nil, nil
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestMaintainOncePurgesOutbound(t *testing.T) {
	f := &fakeMaintainer{}
	maintainOnce(context.Background(), f, DefaultRetention(), quietLog())
	if len(f.outboundDays) != 1 || f.outboundDays[0] != 30 {
		t.Fatalf("PurgeOutboundOlderThan calls = %v, want one call with 30", f.outboundDays)
	}
	if f.staleScoped || len(f.staleAges) != 1 || f.staleAges[0] != store.StaleUpdateAge {
		t.Fatalf("MarkStaleUpdateRuns ages = %v scoped = %v, want one unscoped call of %v", f.staleAges, f.staleScoped, store.StaleUpdateAge)
	}
}

func TestMaintainOnceUsesRetentionParameter(t *testing.T) {
	r := Retention{
		Logs:         7 * 24 * time.Hour,
		LogTemplates: 14 * 24 * time.Hour,
		Metrics1m:    3 * 24 * time.Hour,
		Metrics1h:    60 * 24 * time.Hour,
		OutboundDays: 5,
	}
	f := &fakeMaintainer{}
	maintainOnce(context.Background(), f, r, quietLog())
	if len(f.logWindows) != 1 || f.logWindows[0] != [2]time.Duration{r.Logs, r.LogTemplates} {
		t.Fatalf("PruneLogs windows = %v, want %v", f.logWindows, [2]time.Duration{r.Logs, r.LogTemplates})
	}
	if len(f.rollupWindows) != 1 || f.rollupWindows[0] != [2]time.Duration{r.Metrics1m, r.Metrics1h} {
		t.Fatalf("PruneRollupsWithin windows = %v, want %v", f.rollupWindows, [2]time.Duration{r.Metrics1m, r.Metrics1h})
	}
	if len(f.outboundDays) != 1 || f.outboundDays[0] != 5 {
		t.Fatalf("PurgeOutboundOlderThan calls = %v, want one call with 5", f.outboundDays)
	}
}

func TestDefaultRetentionEqualsToday(t *testing.T) {
	want := Retention{
		Logs:         30 * 24 * time.Hour,
		LogTemplates: 90 * 24 * time.Hour,
		Metrics1m:    store.Rollup1mRetention,
		Metrics1h:    store.Rollup1hRetention,
		OutboundDays: store.OutboundRetentionDays,
	}
	if got := DefaultRetention(); got != want {
		t.Fatalf("DefaultRetention() = %+v, want %+v", got, want)
	}
}
