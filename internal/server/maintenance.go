package server

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/audit"
	"github.com/alexseymer/haetae/internal/store"
)

// RawMetricsRetention is how long 10 s samples are kept before only the
// rollups remain.
const RawMetricsRetention = store.RawRetention

// Retention of stored log events (merged and redacted) and of the template
// judgements agents rely on.
const (
	LogEventRetention    = 30 * 24 * time.Hour
	LogTemplateRetention = 90 * 24 * time.Hour
)

// Retention is how long the telemetry the server collected is kept. It prunes
// collected telemetry only: never the audit log, never data on a Host (its
// volumes or containers), and it is not an operator action. Raw metrics keep
// their fixed 48 h, because the rollups depend on them.
type Retention struct {
	Logs, LogTemplates, Metrics1m, Metrics1h time.Duration
	OutboundDays                             int
}

// DefaultRetention is the retention used when no HAETAE_RETENTION_* variable
// is set.
func DefaultRetention() Retention {
	return Retention{
		Logs:         LogEventRetention,
		LogTemplates: LogTemplateRetention,
		Metrics1m:    store.Rollup1mRetention,
		Metrics1h:    store.Rollup1hRetention,
		OutboundDays: store.OutboundRetentionDays,
	}
}

// StaleDeployAge is how long a running deploy may go without an event before
// it is marked failed ("agent stopped reporting").
//
// Must exceed agent DefaultBuildTimeout + DefaultStartTimeout plus a rollback
// budget: a quiet image pull or `compose up --wait` can leave last_event_at
// idle for the full build/start window, and rollback emits no intermediate
// phases. 45 minutes covers build (15m) + start (3m) + rollback headroom.
const StaleDeployAge = 45 * time.Minute

// MetricsMaintainer is the store work done on a schedule (metrics, logs,
// sessions and deploys).
type MetricsMaintainer interface {
	EnsurePartitions(ctx context.Context, now time.Time) error
	DropExpiredPartitions(ctx context.Context, now time.Time, rawRetention time.Duration) (int, error)
	Rollup(ctx context.Context, now time.Time) error
	PruneRollupsWithin(ctx context.Context, now time.Time, keep1m, keep1h time.Duration) error
	PruneLogs(ctx context.Context, now time.Time, eventRetention, templateRetention time.Duration) error
	PruneSessions(ctx context.Context, now time.Time) error
	ExpireStaleDeploys(ctx context.Context, now time.Time, olderThan time.Duration) (int, error)
	PruneDeploys(ctx context.Context) error
	PurgeOutboundOlderThan(ctx context.Context, days int) (int64, error)
	// MarkStaleUpdateRuns sets non-terminal update runs with no phase for
	// olderThan to unknown. A nil organisation and host sweeps every row the
	// connection can see.
	MarkStaleUpdateRuns(ctx context.Context, orgID, hostID uuid.UUID, now time.Time, olderThan time.Duration) ([]store.UpdateRun, error)
}

// MaintainMetrics runs partition management, rollups and retention once, then
// every interval until ctx ends. Errors are logged and retried next round.
func MaintainMetrics(ctx context.Context, m MetricsMaintainer, every time.Duration, r Retention, log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		maintainOnce(ctx, m, r, log)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func maintainOnce(ctx context.Context, m MetricsMaintainer, r Retention, log *slog.Logger) {
	now := time.Now()
	if err := m.EnsurePartitions(ctx, now); err != nil {
		log.Error("ensure metric partitions", "err", err)
	}
	if err := m.Rollup(ctx, now); err != nil {
		log.Error("roll up metrics", "err", err)
	}
	if n, err := m.DropExpiredPartitions(ctx, now, RawMetricsRetention); err != nil {
		log.Error("drop expired metric partitions", "err", err)
	} else if n > 0 {
		log.Info("dropped expired metric partitions", "count", n)
	}
	if err := m.PruneRollupsWithin(ctx, now, r.Metrics1m, r.Metrics1h); err != nil {
		log.Error("prune metric rollups", "err", err)
	}
	if err := m.PruneLogs(ctx, now, r.Logs, r.LogTemplates); err != nil {
		log.Error("prune logs", "err", err)
	}
	if _, err := m.PurgeOutboundOlderThan(ctx, r.OutboundDays); err != nil {
		log.Error("purge outbound connections", "err", err)
	}
	if err := m.PruneSessions(ctx, now); err != nil {
		log.Error("prune sessions", "err", err)
	}
	if n, err := m.ExpireStaleDeploys(ctx, now, StaleDeployAge); err != nil {
		log.Error("expire stale deploys", "err", err)
	} else if n > 0 {
		log.Info("expired stale deploys", "count", n)
	}
	if err := m.PruneDeploys(ctx); err != nil {
		log.Error("prune deploys", "err", err)
	}
	runs, err := m.MarkStaleUpdateRuns(ctx, uuid.Nil, uuid.Nil, now, store.StaleUpdateAge)
	if err != nil {
		log.Error("mark stale update runs", "err", err)
	} else if len(runs) > 0 {
		log.Info("marked stale update runs unknown", "count", len(runs))
		auditStaleUpdateRuns(ctx, m, runs, now, log)
	}
}

// auditStaleUpdateRuns writes the final system entry for runs the sweep
// marked unknown. The store implements audit.Inserter; a test double that
// does not is logged and skipped.
func auditStaleUpdateRuns(ctx context.Context, m MetricsMaintainer, runs []store.UpdateRun, now time.Time, log *slog.Logger) {
	ins, ok := m.(audit.Inserter)
	if !ok {
		log.Error("audit: record update", "err", "maintainer does not insert audit rows")
		return
	}
	for _, run := range runs {
		if err := audit.Record(ctx, ins, audit.Entry{
			OrgID: run.OrgID, At: now, ActorKind: audit.ActorSystem,
			Trigger: audit.TriggerAuto, ActionKind: audit.ActionUpdateService,
			Target: run.ContainerID, Result: store.UpdateUnknown,
			Detail: map[string]any{
				"run_id":       run.ID.String(),
				"host_id":      run.HostID.String(),
				"container_id": run.ContainerID,
				"from_digest":  run.FromDigest,
				"to_digest":    run.ToDigest,
			},
		}); err != nil {
			log.Error("audit: record update", "err", err, "run_id", run.ID)
		}
	}
}
