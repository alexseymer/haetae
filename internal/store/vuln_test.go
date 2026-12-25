//go:build integration

package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/store/storetest"
)

func seedOrgHost(t *testing.T, s *store.Store) (store.Org, store.Host) {
	t.Helper()
	ctx := context.Background()
	org, err := s.CreateOrg(ctx, "vuln-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := s.CreateEnrollmentToken(ctx, org.ID, "h", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h, err := s.EnrollHost(ctx, tok, store.HostInfo{Hostname: "h"}, func(uuid.UUID) (string, error) {
		return "serial-" + uuid.NewString(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return org, h
}

func TestSaveSbomAndFailedScan(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, h := seedOrgHost(t, s)
	if err := s.ReplaceContainers(ctx, org.ID, h.ID, []store.Container{{
		ContainerID: "c1", Name: "web", State: "running", Image: "img:1",
	}}, true); err != nil {
		t.Fatal(err)
	}

	sc, err := s.SaveSbom(ctx, org.ID, store.SaveSbomInput{
		HostID: h.ID, ContainerID: "c1", Image: "img:1", ImageID: "sha256:abc",
		Trigger: "start", ToolVersion: "syft-1",
		DistroName: "alpine", DistroVersion: "3.20",
		Packages: []store.SbomPackage{{Name: "libfoo", Version: "1.0.0", Type: "apk"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if sc.Status != store.ScanOK || sc.PackageCount != 1 {
		t.Fatalf("scan = %+v", sc)
	}
	sb, err := s.LoadSbom(ctx, org.ID, "sha256:abc")
	if err != nil {
		t.Fatal(err)
	}
	if len(sb.Packages) != 1 || sb.Packages[0].Name != "libfoo" {
		t.Fatalf("packages = %+v", sb.Packages)
	}

	// Failed scan must not wipe SBOM / findings.
	findings := []store.Finding{{
		VulnID: "CVE-1", Package: "libfoo", Version: "1.0.0", Severity: store.FindingHigh,
	}}
	if err := s.ReplaceFindings(ctx, org.ID, "sha256:abc", findings); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordFailedScan(ctx, org.ID, store.FailedScanInput{
		HostID: h.ID, ContainerID: "c1", Image: "img:1", ImageID: "sha256:abc",
		Trigger: "daily", Status: store.ScanFailed, Error: "oom helper",
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.FindingsForContainer(ctx, org.ID, h.ID, "c1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("findings after failed scan = %d, want 1 (must not report zero vulns)", len(got))
	}
	st, err := s.ScanStatusForContainer(ctx, org.ID, h.ID, "c1")
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != store.ScanFailed {
		t.Fatalf("status = %s, want failed", st.Status)
	}
}

func TestReplaceFindingsKeepsFirstSeen(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, h := seedOrgHost(t, s)
	if err := s.ReplaceContainers(ctx, org.ID, h.ID, []store.Container{{
		ContainerID: "c1", Name: "web", State: "running",
	}}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveSbom(ctx, org.ID, store.SaveSbomInput{
		HostID: h.ID, ContainerID: "c1", ImageID: "img1", Trigger: "start",
		Packages: []store.SbomPackage{{Name: "p", Version: "1"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceFindings(ctx, org.ID, "img1", []store.Finding{
		{VulnID: "CVE-1", Package: "p", Version: "1", Severity: store.FindingHigh},
		{VulnID: "CVE-2", Package: "p", Version: "1", Severity: store.FindingMedium},
	}); err != nil {
		t.Fatal(err)
	}
	first, err := s.FindingsForContainer(ctx, org.ID, h.ID, "c1")
	if err != nil {
		t.Fatal(err)
	}
	var firstSeen time.Time
	for _, f := range first {
		if f.VulnID == "CVE-1" {
			firstSeen = f.FirstSeen
		}
	}
	time.Sleep(20 * time.Millisecond)
	if err := s.ReplaceFindings(ctx, org.ID, "img1", []store.Finding{
		{VulnID: "CVE-1", Package: "p", Version: "1", Severity: store.FindingCritical, FixedVersion: "2"},
	}); err != nil {
		t.Fatal(err)
	}
	second, err := s.FindingsForContainer(ctx, org.ID, h.ID, "c1")
	if err != nil {
		t.Fatal(err)
	}
	if len(second) != 1 || second[0].VulnID != "CVE-1" {
		t.Fatalf("after replace: %+v", second)
	}
	if !second[0].FirstSeen.Equal(firstSeen) {
		t.Fatalf("first_seen changed: %v -> %v", firstSeen, second[0].FirstSeen)
	}
	if second[0].Severity != store.FindingCritical || second[0].FixedVersion != "2" {
		t.Fatalf("updated fields: %+v", second[0])
	}
}

func TestSaveSbomRejectsForeignContainer(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, h := seedOrgHost(t, s)
	_, err := s.SaveSbom(ctx, org.ID, store.SaveSbomInput{
		HostID: h.ID, ContainerID: "not-mine", ImageID: "x", Trigger: "start",
	})
	if !errors.Is(err, store.ErrForeignContainer) {
		t.Fatalf("err = %v, want ErrForeignContainer", err)
	}
}

func TestVulnDBUpdate(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	v, err := s.GetVulnDB(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != store.VulnDBNone {
		t.Fatalf("status = %s", v.Status)
	}
	now := time.Now().UTC()
	if err := s.UpdateVulnDB(ctx, store.VulnDB{
		SourceURL: "http://example/db", BuiltAt: &now, CheckedAt: &now, UpdatedAt: &now,
		Status: store.VulnDBOK,
	}); err != nil {
		t.Fatal(err)
	}
	v2, err := s.GetVulnDB(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if v2.Status != store.VulnDBOK || v2.SourceURL != "http://example/db" {
		t.Fatalf("%+v", v2)
	}
}

func TestLatestOKScanForContainer(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, h := seedOrgHost(t, s)
	if err := s.ReplaceContainers(ctx, org.ID, h.ID, []store.Container{{
		ContainerID: "c1", Name: "web", State: "running", Image: "img:1",
	}}, true); err != nil {
		t.Fatal(err)
	}

	if _, err := s.LatestOKScanForContainer(ctx, org.ID, h.ID, "c1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("no scans: err = %v, want ErrNotFound", err)
	}

	okAt := time.Now().Add(-2 * time.Hour)
	if _, err := s.SaveSbom(ctx, org.ID, store.SaveSbomInput{
		HostID: h.ID, ContainerID: "c1", Image: "img:1", ImageID: "sha256:old",
		Trigger: "start", ToolVersion: "syft-1", FinishedAt: &okAt,
		Packages: []store.SbomPackage{{Name: "libfoo", Version: "1.0.0", Type: "apk"}},
	}); err != nil {
		t.Fatal(err)
	}
	failAt := time.Now().Add(-time.Hour)
	if _, err := s.RecordFailedScan(ctx, org.ID, store.FailedScanInput{
		HostID: h.ID, ContainerID: "c1", Image: "img:1", ImageID: "sha256:new",
		Trigger: "daily", Status: store.ScanFailed, Error: "oom helper", FinishedAt: &failAt,
	}); err != nil {
		t.Fatal(err)
	}

	got, err := s.LatestOKScanForContainer(ctx, org.ID, h.ID, "c1")
	if err != nil {
		t.Fatalf("err = %v, want the older ok scan", err)
	}
	if got.Status != store.ScanOK || got.ImageID != "sha256:old" {
		t.Fatalf("scan = %+v, want ok scan for sha256:old", got)
	}

	other, _ := seedOrgHost(t, s)
	if _, err := s.LatestOKScanForContainer(ctx, other.ID, h.ID, "c1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("other org: err = %v, want ErrNotFound", err)
	}
}

func TestSaveSbomUnreadableCopiedAndCleared(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, h := seedOrgHost(t, s)
	if err := s.ReplaceContainers(ctx, org.ID, h.ID, []store.Container{
		{ContainerID: "c1", Name: "web", State: "running", Image: "img:1"},
		{ContainerID: "c2", Name: "web2", State: "running", Image: "img:1"},
	}, true); err != nil {
		t.Fatal(err)
	}

	files := []string{"/var/lib/dpkg/status", "/usr/lib/os-release"}
	sc, err := s.SaveSbom(ctx, org.ID, store.SaveSbomInput{
		HostID: h.ID, ContainerID: "c1", Image: "img:1", ImageID: "sha256:abc",
		Trigger: "start", Packages: []store.SbomPackage{{Name: "libfoo", Version: "1", Type: "apk"}},
		UnreadableCount: 5, UnreadableFiles: files,
		Also: []store.ScannedContainer{{ContainerID: "c2", Image: "img:1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if sc.UnreadableCount != 5 || len(sc.UnreadableFiles) != 2 {
		t.Fatalf("saved scan = %+v", sc)
	}

	for _, id := range []string{"c1", "c2"} {
		got, err := s.LatestScanForContainer(ctx, org.ID, h.ID, id)
		if err != nil {
			t.Fatal(err)
		}
		if got.UnreadableCount != 5 || len(got.UnreadableFiles) != 2 || got.UnreadableFiles[0] != files[0] {
			t.Fatalf("%s latest = %+v", id, got)
		}
		ok, err := s.LatestOKScanForContainer(ctx, org.ID, h.ID, id)
		if err != nil || ok.UnreadableCount != 5 {
			t.Fatalf("%s latest ok = %+v %v", id, ok, err)
		}
		st, err := s.ScanStatusForContainer(ctx, org.ID, h.ID, id)
		if err != nil || st.UnreadableCount != 5 {
			t.Fatalf("%s status = %+v %v", id, st, err)
		}
	}

	views, err := s.ContainerVulnViews(ctx, org.ID, h.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, v := range views {
		if v.ContainerID == "c1" || v.ContainerID == "c2" {
			found++
			if v.UnreadableCount != 5 || len(v.UnreadableFiles) != 2 {
				t.Fatalf("view %s = %+v", v.ContainerID, v)
			}
		}
	}
	if found != 2 {
		t.Fatalf("views missing containers: %+v", views)
	}

	if _, err := s.RecordFailedScan(ctx, org.ID, store.FailedScanInput{
		HostID: h.ID, ContainerID: "c1", Image: "img:1", ImageID: "sha256:abc",
		Trigger: "daily", Status: store.ScanFailed, Error: "helper crashed",
	}); err != nil {
		t.Fatal(err)
	}
	failed, err := s.LatestScanForContainer(ctx, org.ID, h.ID, "c1")
	if err != nil {
		t.Fatal(err)
	}
	if failed.UnreadableCount != 0 || len(failed.UnreadableFiles) != 0 {
		t.Fatalf("failed scan kept unreadable: %+v", failed)
	}

	clean, err := s.SaveSbom(ctx, org.ID, store.SaveSbomInput{
		HostID: h.ID, ContainerID: "c1", Image: "img:1", ImageID: "sha256:abc",
		Trigger: "forced", Packages: []store.SbomPackage{{Name: "libfoo", Version: "1", Type: "apk"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if clean.UnreadableCount != 0 || len(clean.UnreadableFiles) != 0 {
		t.Fatalf("clean scan = %+v", clean)
	}
	st, err := s.ScanStatusForContainer(ctx, org.ID, h.ID, "c1")
	if err != nil || st.UnreadableCount != 0 {
		t.Fatalf("clean status = %+v %v", st, err)
	}
}
