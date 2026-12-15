package server

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/changes"
	"github.com/alexseymer/haetae/internal/store"
)

// SnapshotStore is what the change report needs from the store.
type SnapshotStore interface {
	ListAllHosts(ctx context.Context) ([]store.HostRef, error)
	LatestHostSnapshotAt(ctx context.Context, orgID, hostID uuid.UUID) (time.Time, bool, error)
	BuildHostSnapshot(ctx context.Context, orgID, hostID uuid.UUID, now time.Time) (changes.Snapshot, error)
	SaveHostSnapshot(ctx context.Context, orgID, hostID uuid.UUID, s changes.Snapshot) error
	PruneHostSnapshots(ctx context.Context, olderThan time.Time) (int64, error)
}

const (
	// snapshotMinAge is how old the newest snapshot of a Host must be before
	// another one is taken: one per day.
	snapshotMinAge = 24 * time.Hour
	// snapshotRetention is how long snapshots are kept.
	snapshotRetention = 30 * 24 * time.Hour
)

// RunSnapshots takes the daily Host snapshots of the change report, once at
// start and then every `every`, until ctx ends.
func RunSnapshots(ctx context.Context, st SnapshotStore, every time.Duration, now func() time.Time, log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		snapshotOnce(ctx, st, now(), log)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// snapshotOnce takes a snapshot of every active Host whose newest one is at
// least a day old, then prunes snapshots older than the retention. A failure
// on one Host is logged and does not stop the others.
func snapshotOnce(ctx context.Context, st SnapshotStore, now time.Time, log *slog.Logger) {
	hosts, err := st.ListAllHosts(ctx)
	if err != nil {
		log.Error("list hosts for snapshots", "err", err)
	}
	for _, h := range hosts {
		if err := snapshotHost(ctx, st, h, now); err != nil {
			log.Error("take host snapshot", "host", h.ID.String(), "err", err)
		}
	}
	if _, err := st.PruneHostSnapshots(ctx, now.Add(-snapshotRetention)); err != nil {
		log.Error("prune host snapshots", "err", err)
	}
}

func snapshotHost(ctx context.Context, st SnapshotStore, h store.HostRef, now time.Time) error {
	at, ok, err := st.LatestHostSnapshotAt(ctx, h.OrgID, h.ID)
	if err != nil {
		return err
	}
	if ok && now.Sub(at) < snapshotMinAge {
		return nil
	}
	snap, err := st.BuildHostSnapshot(ctx, h.OrgID, h.ID, now)
	if err != nil {
		return err
	}
	return st.SaveHostSnapshot(ctx, h.OrgID, h.ID, snap)
}
