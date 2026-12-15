package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/store"
)

// fakeFindingStore adds the Finding history methods to the snapshot fake.
type fakeFindingStore struct {
	*fakeSnapshotStore
	recorded   map[uuid.UUID]store.FindingCounts
	recordDay  time.Time
	countErr   map[uuid.UUID]error
	exceptOrgs []uuid.UUID
	pruneCut   time.Time
}

func (f *fakeFindingStore) ActiveVulnExceptionsForOrg(_ context.Context, orgID uuid.UUID, _ time.Time) (store.ExceptionSet, error) {
	f.exceptOrgs = append(f.exceptOrgs, orgID)
	return store.ExceptionSet{}, nil
}

func (f *fakeFindingStore) HostFindingCounts(_ context.Context, _, hostID uuid.UUID, _ store.ExceptionSet) (store.FindingCounts, error) {
	if err := f.countErr[hostID]; err != nil {
		return store.FindingCounts{}, err
	}
	return store.FindingCounts{High: 1}, nil
}

func (f *fakeFindingStore) RecordFindingCounts(_ context.Context, _, hostID uuid.UUID, day time.Time, c store.FindingCounts) error {
	f.recorded[hostID] = c
	f.recordDay = day
	return nil
}

func (f *fakeFindingStore) PruneFindingCounts(_ context.Context, olderThan time.Time) (int64, error) {
	f.pruneCut = olderThan
	return 0, nil
}

func TestSnapshotOnceRecordsFindingCountsPerHostAndDay(t *testing.T) {
	now := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	org := uuid.New()
	ok, failing := uuid.New(), uuid.New()
	f := &fakeFindingStore{
		fakeSnapshotStore: &fakeSnapshotStore{
			hosts: []store.HostRef{{OrgID: org, ID: ok}, {OrgID: org, ID: failing}},
		},
		recorded: map[uuid.UUID]store.FindingCounts{},
		countErr: map[uuid.UUID]error{failing: errors.New("boom")},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	snapshotOnce(context.Background(), f, now, log)

	if _, ok := f.recorded[ok]; !ok {
		t.Fatalf("no counts recorded for the healthy host: %+v", f.recorded)
	}
	if _, ok := f.recorded[failing]; ok {
		t.Fatal("counts recorded for a host whose count failed")
	}
	if want := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC); !f.recordDay.Equal(want) {
		t.Fatalf("recorded day %v, want %v", f.recordDay, want)
	}
	if len(f.exceptOrgs) != 1 {
		t.Fatalf("accepted risks loaded %d times for one organisation, want 1", len(f.exceptOrgs))
	}
	if want := now.AddDate(0, 0, -400); !f.pruneCut.Equal(want) {
		t.Fatalf("finding counts pruned before %v, want %v", f.pruneCut, want)
	}
}
