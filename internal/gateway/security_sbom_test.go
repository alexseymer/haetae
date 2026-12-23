package gateway

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
	"github.com/alexseymer/haetae/internal/store"
)

type fakeSbomStore struct {
	mu            sync.Mutex
	matchStates   []string
	belong        map[string]bool
	saved         []store.SaveSbomInput
	failed        []store.FailedScanInput
	rejectForeign bool
}

func (f *fakeSbomStore) ContainerBelongsToHost(_ context.Context, _, _ uuid.UUID, containerID string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if containerID == "" {
		return true, nil
	}
	if f.belong != nil {
		return f.belong[containerID], nil
	}
	return !f.rejectForeign, nil
}

func (f *fakeSbomStore) SaveSbom(_ context.Context, _ uuid.UUID, in store.SaveSbomInput) (store.Scan, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if in.ContainerID != "" && f.belong != nil && !f.belong[in.ContainerID] {
		return store.Scan{}, store.ErrForeignContainer
	}
	f.saved = append(f.saved, in)
	return store.Scan{ID: uuid.New(), Status: store.ScanOK, ImageID: in.ImageID}, nil
}

func (f *fakeSbomStore) RecordFailedScan(_ context.Context, _ uuid.UUID, in store.FailedScanInput) (store.Scan, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failed = append(f.failed, in)
	return store.Scan{Status: in.Status}, nil
}

func (f *fakeSbomStore) ReplaceFindings(context.Context, uuid.UUID, string, []store.Finding) error {
	return nil
}
func (f *fakeSbomStore) SetMatchState(_ context.Context, _ uuid.UUID, img, status, _ string, _ *time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.matchStates = append(f.matchStates, img+":"+status)
	return nil
}

type fakeMatchQueue struct {
	ready bool
	full  bool
	n     int
}

func (q *fakeMatchQueue) EnqueueMatch(uuid.UUID, string) bool {
	if q.full {
		return false
	}
	q.n++
	return true
}
func (q *fakeMatchQueue) Ready() bool { return q.ready }

func TestHandleSbomReportRejectsForeignContainer(t *testing.T) {
	g := New(nil, nil, Config{}, slog.Default())
	st := &fakeSbomStore{belong: map[string]bool{"mine": true}}
	g.SetSbomHandlers(st, &fakeMatchQueue{})
	s := &session{hostID: uuid.New(), orgID: uuid.New()}
	g.handleSbomReport(context.Background(), s, &agentv1.SbomReport{
		ContainerId: "other", ImageId: "sha", Status: "ok", Trigger: "start",
		Packages: []*agentv1.SbomPackage{{Name: "p", Version: "1"}},
	})
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.saved) != 0 {
		t.Fatalf("saved foreign report: %+v", st.saved)
	}
}

func TestHandleSbomReportRejectsOversize(t *testing.T) {
	g := New(nil, nil, Config{}, slog.Default())
	st := &fakeSbomStore{}
	g.SetSbomHandlers(st, &fakeMatchQueue{})
	s := &session{hostID: uuid.New(), orgID: uuid.New()}
	pkgs := make([]*agentv1.SbomPackage, store.MaxSbomPackages+1)
	for i := range pkgs {
		pkgs[i] = &agentv1.SbomPackage{Name: "p", Version: "1"}
	}
	g.handleSbomReport(context.Background(), s, &agentv1.SbomReport{
		ImageId: "sha", Status: "ok", Trigger: "start", Packages: pkgs,
	})
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.saved) != 0 {
		t.Fatal("saved oversize report")
	}
	if len(st.failed) != 1 || st.failed[0].Status != store.ScanFailed {
		t.Fatalf("failed = %+v", st.failed)
	}
}

func TestHandleSbomReportOK(t *testing.T) {
	g := New(nil, nil, Config{}, slog.Default())
	st := &fakeSbomStore{}
	q := &fakeMatchQueue{ready: true}
	g.SetSbomHandlers(st, q)
	s := &session{hostID: uuid.New(), orgID: uuid.New()}
	g.handleSbomReport(context.Background(), s, &agentv1.SbomReport{
		ImageId: "sha256:x", Status: "ok", Trigger: "deploy",
		DistroName: "alpine", DistroVersion: "3.20",
		Packages: []*agentv1.SbomPackage{{Name: "libfoo", Version: "1.0.0", Type: "apk"}},
	})
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.saved) != 1 {
		t.Fatalf("saved = %d", len(st.saved))
	}
	if q.n != 1 {
		t.Fatalf("match enqueue = %d", q.n)
	}
}

func TestHandleSbomReportMarksPendingWhenQueueFullOrNotReady(t *testing.T) {
	for name, q := range map[string]*fakeMatchQueue{
		"full":      {ready: true, full: true},
		"not ready": {ready: false},
	} {
		t.Run(name, func(t *testing.T) {
			g := New(nil, nil, Config{}, slog.Default())
			st := &fakeSbomStore{}
			g.SetSbomHandlers(st, q)
			s := &session{hostID: uuid.New(), orgID: uuid.New()}
			g.handleSbomReport(context.Background(), s, &agentv1.SbomReport{
				ImageId: "sha256:x", Status: "ok", Trigger: "deploy",
				Packages: []*agentv1.SbomPackage{{Name: "p", Version: "1"}},
			})
			st.mu.Lock()
			defer st.mu.Unlock()
			if len(st.saved) != 1 || len(st.matchStates) != 1 || st.matchStates[0] != "sha256:x:pending" {
				t.Fatalf("saved=%d matchStates=%v", len(st.saved), st.matchStates)
			}
		})
	}
}

func TestHandleSbomReportOversizeForeignContainerNotRecorded(t *testing.T) {
	g := New(nil, nil, Config{}, slog.Default())
	st := &fakeSbomStore{belong: map[string]bool{"mine": true}}
	g.SetSbomHandlers(st, &fakeMatchQueue{})
	s := &session{hostID: uuid.New(), orgID: uuid.New()}
	pkgs := make([]*agentv1.SbomPackage, store.MaxSbomPackages+1)
	for i := range pkgs {
		pkgs[i] = &agentv1.SbomPackage{Name: "p", Version: "1"}
	}
	g.handleSbomReport(context.Background(), s, &agentv1.SbomReport{
		ContainerId: "other", ImageId: "sha", Status: "ok", Trigger: "start", Packages: pkgs,
	})
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.failed) != 0 {
		t.Fatalf("oversize report for a foreign container must not be recorded: %+v", st.failed)
	}
}

func TestHandleSbomReportRateLimited(t *testing.T) {
	g := New(nil, nil, Config{}, slog.Default())
	st := &fakeSbomStore{}
	g.SetSbomHandlers(st, &fakeMatchQueue{})
	s := &session{hostID: uuid.New(), orgID: uuid.New(), sbomLim: newTokenBucket(1, 2)}
	for i := 0; i < 10; i++ {
		g.handleSbomReport(context.Background(), s, &agentv1.SbomReport{
			ImageId: "sha", Status: "failed", Error: "x", Trigger: "start",
		})
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.failed) > 3 || s.droppedSecurity.Load() < 7 {
		t.Fatalf("recorded=%d dropped=%d", len(st.failed), s.droppedSecurity.Load())
	}
}

func TestHandleSbomReportSharedImage(t *testing.T) {
	also := []*agentv1.ScannedContainer{{ContainerId: "gone2", Image: "a:2"}, {}, {ContainerId: "c1", Image: "a:1"}, {ContainerId: "c2", Image: "a:2"}}
	for _, tc := range []struct {
		name, cid, wantCID, wantImage string
		also                          []store.ScannedContainer
	}{
		{"asking container exists", "c0", "c0", "a:0", []store.ScannedContainer{{ContainerID: "gone2", Image: "a:2"}, {ContainerID: "c1", Image: "a:1"}, {ContainerID: "c2", Image: "a:2"}}},
		{"asking container is gone", "gone", "c1", "a:1", []store.ScannedContainer{{ContainerID: "c2", Image: "a:2"}}},
		{"candidate", "", "", "a:0", nil},
	} {
		for _, status := range []string{store.ScanOK, store.ScanOOM} {
			t.Run(tc.name+" "+status, func(t *testing.T) {
				st := &fakeSbomStore{belong: map[string]bool{"c0": true, "c1": true, "c2": true}}
				g := &Gateway{log: slog.Default(), sbomStore: st}
				g.handleSbomReport(context.Background(), &session{hostID: uuid.New(), orgID: uuid.New()}, &agentv1.SbomReport{
					ContainerId: tc.cid, Image: "a:0", ImageId: "sha256:a", Trigger: "daily", Status: status, Error: "x", AlsoContainers: also,
				})
				var cid, image string
				var got []store.ScannedContainer
				switch {
				case len(st.saved) == 1 && len(st.failed) == 0 && status == store.ScanOK:
					cid, image, got = st.saved[0].ContainerID, st.saved[0].Image, st.saved[0].Also
				case len(st.failed) == 1 && len(st.saved) == 0 && status != store.ScanOK:
					cid, image, got = st.failed[0].ContainerID, st.failed[0].Image, st.failed[0].Also
				default:
					t.Fatalf("saved=%v failed=%v", st.saved, st.failed)
				}
				if cid != tc.wantCID || image != tc.wantImage || !slices.Equal(got, tc.also) {
					t.Fatalf("stored %q %q also %v, want %q %q also %v", cid, image, got, tc.wantCID, tc.wantImage, tc.also)
				}
			})
		}
	}
}
