package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/changes"
	"github.com/alexseymer/haetae/internal/store"
)

type fakeSnapshotStore struct {
	hosts     []store.HostRef
	latest    map[uuid.UUID]time.Time // host → when its newest snapshot was taken
	buildErr  map[uuid.UUID]error
	saved     []uuid.UUID
	pruneCut  time.Time
	pruneRuns int
}

func (f *fakeSnapshotStore) ListAllHosts(context.Context) ([]store.HostRef, error) {
	return f.hosts, nil
}

func (f *fakeSnapshotStore) LatestHostSnapshotAt(_ context.Context, _, hostID uuid.UUID) (time.Time, bool, error) {
	at, ok := f.latest[hostID]
	return at, ok, nil
}

func (f *fakeSnapshotStore) BuildHostSnapshot(_ context.Context, _, hostID uuid.UUID, now time.Time) (changes.Snapshot, error) {
	if err := f.buildErr[hostID]; err != nil {
		return changes.Snapshot{}, err
	}
	return changes.Snapshot{Version: 1, TakenAt: now}, nil
}

func (f *fakeSnapshotStore) SaveHostSnapshot(_ context.Context, _, hostID uuid.UUID, _ changes.Snapshot) error {
	f.saved = append(f.saved, hostID)
	return nil
}

func (f *fakeSnapshotStore) PruneHostSnapshots(_ context.Context, olderThan time.Time) (int64, error) {
	f.pruneCut = olderThan
	f.pruneRuns++
	return 0, nil
}

func TestSnapshotOnceTakesDailyAndPrunes(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	org := uuid.New()
	none, failing, old, fresh := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	f := &fakeSnapshotStore{
		hosts: []store.HostRef{
			{OrgID: org, ID: none},    // no snapshot yet: saved
			{OrgID: org, ID: failing}, // build fails: logged, loop goes on
			{OrgID: org, ID: old},     // 25 h old: saved
			{OrgID: org, ID: fresh},   // 23 h old: skipped
		},
		latest: map[uuid.UUID]time.Time{
			old:   now.Add(-25 * time.Hour),
			fresh: now.Add(-23 * time.Hour),
		},
		buildErr: map[uuid.UUID]error{failing: errors.New("boom")},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	snapshotOnce(context.Background(), f, now, log)

	want := []uuid.UUID{none, old}
	if len(f.saved) != len(want) {
		t.Fatalf("saved %v, want %v", f.saved, want)
	}
	for i := range want {
		if f.saved[i] != want[i] {
			t.Fatalf("saved[%d] = %v, want %v", i, f.saved[i], want[i])
		}
	}
	if f.pruneRuns != 1 || !f.pruneCut.Equal(now.Add(-30*24*time.Hour)) {
		t.Fatalf("prune ran %d times with cutoff %v, want once at %v", f.pruneRuns, f.pruneCut, now.Add(-30*24*time.Hour))
	}
}
