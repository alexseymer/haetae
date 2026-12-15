//go:build integration

package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/changes"
	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/store/storetest"
)

// seedSnapshotHost gives one Host two live containers and one removed one,
// a published and an unpublished port, a scan with a critical and a low
// finding, a privileged container, a disk metric and a Compose project with
// one deploy.
func seedSnapshotHost(t *testing.T, s *store.Store, org store.Org, host store.Host, now time.Time) {
	t.Helper()
	ctx := context.Background()
	if err := s.EnsurePartitions(ctx, now); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceContainers(ctx, org.ID, host.ID, []store.Container{
		{ContainerID: "c1", Name: "web", Stack: "shop", Image: "nginx:1.27", State: "running"},
		{ContainerID: "c2", Name: "db", Stack: "shop", Image: "postgres:16", State: "running"},
		{ContainerID: "c3", Name: "old", Stack: "shop", Image: "busybox", State: "exited"},
	}, true); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceContainers(ctx, org.ID, host.ID, []store.Container{
		{ContainerID: "c1", Name: "web", Stack: "shop", Image: "nginx:1.27", State: "running", Ports: []store.Port{
			{IP: "0.0.0.0", Private: 80, Public: 8080, Proto: "tcp"},
			{IP: "", Private: 9000, Public: 0, Proto: "tcp"},
		}},
		{ContainerID: "c2", Name: "db", Stack: "shop", Image: "postgres:16", State: "running"},
	}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveSbom(ctx, org.ID, store.SaveSbomInput{
		HostID: host.ID, ContainerID: "c1", Image: "nginx:1.27", ImageID: "sha256:aaa", Trigger: "start",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceFindings(ctx, org.ID, "sha256:aaa", []store.Finding{
		{VulnID: "CVE-2026-0001", Package: "openssl", Version: "3.0.1", Severity: "critical", FirstSeen: now, LastSeen: now},
		{VulnID: "CVE-2026-0002", Package: "zlib", Version: "1.2", Severity: "low", FirstSeen: now, LastSeen: now},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceMisconfigs(ctx, org.ID, host.ID, []store.Misconfig{
		{ContainerID: "c2", Kind: "privileged", Severity: "high", Detail: "privileged"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertHostMetrics(ctx, org.ID, host.ID, []store.HostMetric{
		{TS: now.Add(-2 * time.Minute), DiskTotal: 1000, DiskUsed: 900},
		{TS: now.Add(-time.Minute), DiskTotal: 1000, DiskUsed: 250},
	}); err != nil {
		t.Fatal(err)
	}
}

func TestBuildHostSnapshotCoversEveryField(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	org, host := seedBriefingOrg(t, s, "snap")
	seedSnapshotHost(t, s, org, host, now)

	got, err := s.BuildHostSnapshot(ctx, org.ID, host.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	want := changes.Snapshot{
		Version: 1,
		TakenAt: now,
		Containers: []changes.Container{
			{Name: "db", Stack: "shop", Image: "postgres:16", ImageID: "", State: "running",
				Ports: []changes.Port{}, Privileged: true},
			{Name: "web", Stack: "shop", Image: "nginx:1.27", ImageID: "sha256:aaa", State: "running",
				Ports: []changes.Port{{HostIP: "0.0.0.0", HostPort: 8080, Proto: "tcp"}}},
		},
		DiskUsedPct: 25,
		Findings:    []string{"CVE-2026-0001|sha256:aaa"},
	}
	gotJSON, _ := json.Marshal(got)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("snapshot mismatch\n got: %s\nwant: %s", gotJSON, wantJSON)
	}
}

func TestHostSnapshotRoundTripAndBefore(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	base := time.Now().UTC().Truncate(time.Microsecond).Add(-72 * time.Hour)
	org, host := seedBriefingOrg(t, s, "roundtrip")
	if err := s.EnsurePartitions(ctx, base); err != nil {
		t.Fatal(err)
	}

	if _, ok, err := s.LatestHostSnapshotAt(ctx, org.ID, host.ID); err != nil || ok {
		t.Fatalf("no snapshot yet: ok=%v err=%v", ok, err)
	}
	var saved []changes.Snapshot
	for i := 0; i < 3; i++ {
		snap := changes.Snapshot{Version: 1, TakenAt: base.Add(time.Duration(i) * 24 * time.Hour),
			DiskUsedPct: float64(10 * i), Findings: []string{"CVE-x|img"}}
		if err := s.SaveHostSnapshot(ctx, org.ID, host.ID, snap); err != nil {
			t.Fatal(err)
		}
		saved = append(saved, snap)
	}

	got, ok, err := s.HostSnapshotBefore(ctx, org.ID, host.ID, base.Add(36*time.Hour))
	if err != nil || !ok {
		t.Fatalf("HostSnapshotBefore: ok=%v err=%v", ok, err)
	}
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(saved[1])
	if string(a) != string(b) {
		t.Fatalf("picked the wrong snapshot\n got: %s\nwant: %s", a, b)
	}
	if _, ok, _ := s.HostSnapshotBefore(ctx, org.ID, host.ID, base.Add(-time.Hour)); ok {
		t.Fatal("a snapshot before the first one was found")
	}
	latest, ok, err := s.LatestHostSnapshotAt(ctx, org.ID, host.ID)
	if err != nil || !ok || !latest.Equal(saved[2].TakenAt) {
		t.Fatalf("LatestHostSnapshotAt = %v, %v, %v; want %v", latest, ok, err, saved[2].TakenAt)
	}

	n, err := s.PruneHostSnapshots(ctx, base.Add(36*time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("PruneHostSnapshots removed %d rows (err %v); want 2", n, err)
	}
	if _, ok, _ := s.HostSnapshotBefore(ctx, org.ID, host.ID, base.Add(36*time.Hour)); ok {
		t.Fatal("pruned snapshot still readable")
	}
	if latest, ok, _ := s.LatestHostSnapshotAt(ctx, org.ID, host.ID); !ok || !latest.Equal(saved[2].TakenAt) {
		t.Fatal("prune removed a snapshot that was not old")
	}
}

func TestDeployWindowsUsesStartedInterval(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	org, host := seedBriefingOrg(t, s, "windows")
	p, err := s.CreateProject(ctx, org.ID, host.ID, uuid.New(), store.ProjectInput{
		Name: "shop", SourceKind: "git", GitURL: "https://example.com/shop.git", GitRef: "main", ComposePath: "compose.yaml",
	})
	if err != nil {
		t.Fatal(err)
	}
	inside, err := s.CreateDeploy(ctx, p, "manual", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool().Exec(ctx, `UPDATE deploys SET status = 'healthy' WHERE id = $1`, inside.ID); err != nil {
		t.Fatal(err)
	}
	outside, err := s.CreateDeploy(ctx, p, "manual", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	start := now.Add(-time.Hour)
	if _, err := s.Pool().Exec(ctx, `UPDATE deploys SET started_at = $2, finished_at = $3 WHERE id = $1`,
		inside.ID, start, start.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool().Exec(ctx, `UPDATE deploys SET started_at = $2 WHERE id = $1`,
		outside.ID, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	ws, err := s.DeployWindows(ctx, org.ID, host.ID, now.Add(-2*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(ws) != 1 || ws[0].Stack != "shop" || !ws[0].From.Equal(start) || !ws[0].To.Equal(start.Add(5*time.Minute)) {
		t.Fatalf("DeployWindows = %+v", ws)
	}
}

// seedA05TenantRows gives an organisation one snapshot, for the tenant
// isolation test.
func seedA05TenantRows(t *testing.T, s *store.Store, org store.Org, host store.Host) {
	t.Helper()
	if err := s.SaveHostSnapshot(context.Background(), org.ID, host.ID, changes.Snapshot{
		Version: 1, TakenAt: time.Now().UTC().Truncate(time.Microsecond), DiskUsedPct: -1,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestHostSnapshotsAreTenantScoped(t *testing.T) {
	o := seedTwoOrgs(t)
	ctx := context.Background()
	future := time.Now().Add(time.Hour)

	if _, ok, err := o.s.ForOrg(o.orgA.ID).HostSnapshotBefore(ctx, o.orgA.ID, o.hostA.ID, future); err != nil || !ok {
		t.Fatalf("organisation A cannot read its own snapshot: ok=%v err=%v", ok, err)
	}
	if _, ok, err := o.s.ForOrg(o.orgB.ID).HostSnapshotBefore(ctx, o.orgA.ID, o.hostA.ID, future); err != nil || ok {
		t.Fatalf("organisation B reads organisation A's snapshot: ok=%v err=%v", ok, err)
	}
}

func TestBuildHostSnapshotCarriesDrift(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	org, host := seedBriefingOrg(t, s, "snapdrift")
	seedSnapshotHost(t, s, org, host, now)
	if err := s.UpsertImageUpdate(ctx, store.ImageUpdate{
		OrgID: org.ID, HostID: host.ID, ContainerID: "c1", Image: "nginx:1.27",
		Decision: "current", Reason: "same digest", Drift: store.DriftChanged,
	}); err != nil {
		t.Fatal(err)
	}

	got, err := s.BuildHostSnapshot(ctx, org.ID, host.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	drift := map[string]string{}
	for _, c := range got.Containers {
		drift[c.Name] = c.Drift
	}
	if drift["web"] != store.DriftChanged || drift["db"] != "" {
		t.Fatalf("drift = %v, want web=changed and db empty", drift)
	}
}
