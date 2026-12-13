//go:build integration

package alerts_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/alerts"
	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/store/storetest"
	"github.com/alexseymer/haetae/internal/vuln"
)

// TestNewCVEAdvisoryToAlertRealGrypeDB mirrors TestNewCVEAdvisoryToAlert but
// obtains findings from a real Grype v6 database (no crafted advisories, AI
// disabled). Skip unless HAETAE_GRYPE_DB_DIR points at a directory that already
// contains vulnerability.db — do not download a database in this test.
//
// Maintainer run (scoped, niced):
//
//	export HAETAE_GRYPE_DB_DIR=/path/to/grype/db   # dir with vulnerability.db
//	export GOFLAGS=-p=1
//	nice -n 10 go test ./internal/alerts/ -tags=integration -count=1 -run TestNewCVEAdvisoryToAlertRealGrypeDB
func TestNewCVEAdvisoryToAlertRealGrypeDB(t *testing.T) {
	dbDir := os.Getenv("HAETAE_GRYPE_DB_DIR")
	if dbDir == "" {
		t.Skip("set HAETAE_GRYPE_DB_DIR to a Grype v6 database directory (contains vulnerability.db)")
	}
	if _, err := os.Stat(filepath.Join(dbDir, "vulnerability.db")); err != nil {
		t.Fatalf("HAETAE_GRYPE_DB_DIR=%q: %v", dbDir, err)
	}

	matcher, err := vuln.OpenGrypeMatcher(dbDir)
	if err != nil {
		t.Fatalf("OpenGrypeMatcher: %v", err)
	}
	defer matcher.Close()

	// Intentionally old openssl on debian 10: still present in Grype feeds and
	// expected to yield at least one high/critical finding.
	sbom := vuln.Sbom{
		ImageID: "sha256:real-grype-openssl", DistroName: "debian", DistroVersion: "10",
		Packages: []vuln.Package{{
			Name: "openssl", Version: "1.1.1d-0+deb10u7", Type: "deb",
			PURL: "pkg:deb/debian/openssl@1.1.1d-0+deb10u7?distro=debian-10&upstream=openssl",
		}},
	}
	findings, _, err := matcher.Match(context.Background(), sbom)
	if err != nil {
		t.Fatalf("Match: %v", err)
	}
	var top *vuln.Finding
	for i := range findings {
		sev := findings[i].Severity
		if sev == "critical" || sev == "high" {
			top = &findings[i]
			break
		}
	}
	if top == nil {
		t.Fatalf("real Grype DB returned no high/critical finding for openssl 1.1.1d on debian 10 (%d findings); database may be incomplete", len(findings))
	}

	s := storetest.New(t)
	ctx := context.Background()
	org, err := s.CreateOrg(ctx, "cve-real-grype")
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := s.CreateEnrollmentToken(ctx, org.ID, "h", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h, err := s.EnrollHost(ctx, tok, store.HostInfo{Hostname: "h1"}, func(uuid.UUID) (string, error) {
		return "serial-real-grype", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkSeen(ctx, h.ID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	started := time.Now().UTC().Add(-time.Hour)
	if err := s.ReplaceContainers(ctx, org.ID, h.ID, []store.Container{{
		ContainerID: "web1", Name: "web", State: "running", Image: "app:old-openssl", StartedAt: &started,
	}}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveSbom(ctx, org.ID, store.SaveSbomInput{
		HostID: h.ID, ContainerID: "web1", Image: "app:old-openssl", ImageID: sbom.ImageID,
		Trigger: "start", DistroName: sbom.DistroName, DistroVersion: sbom.DistroVersion,
		Packages: []store.SbomPackage{{
			Name: sbom.Packages[0].Name, Version: sbom.Packages[0].Version,
			Type: sbom.Packages[0].Type, PURL: sbom.Packages[0].PURL,
		}},
	}); err != nil {
		t.Fatal(err)
	}

	eval := alerts.NewEvaluator(s, alerts.NopNotifier{}, alerts.Config{Interval: 50 * time.Millisecond}, nil)
	eval.EvaluateOnce(ctx)
	if n, _ := s.ListFiringAlerts(ctx, org.ID); len(n) != 0 {
		t.Fatalf("unexpected alerts before advisory: %d", len(n))
	}

	start := time.Now()
	storeFindings := vuln.ToStoreFindings(findings)
	// Keep only high/critical so the new_cve rule fires; mirror production severity filter.
	filtered := storeFindings[:0]
	for _, f := range storeFindings {
		if f.Severity == store.FindingCritical || f.Severity == store.FindingHigh {
			filtered = append(filtered, f)
		}
	}
	if err := s.ReplaceFindings(ctx, org.ID, sbom.ImageID, filtered); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMatchState(ctx, org.ID, sbom.ImageID, store.MatchOK, "", nil); err != nil {
		t.Fatal(err)
	}
	eval.Nudge()
	eval.EvaluateOnce(ctx)
	dur := time.Since(start)
	fmt.Printf("MEASURE new-advisory-to-alert-real-grype: %s (vuln=%s severity=%s)\n", dur, top.VulnID, top.Severity)

	alertsList, err := s.ListFiringAlerts(ctx, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(alertsList) == 0 || alertsList[0].Rule != store.RuleNewCVE {
		t.Fatalf("alerts = %+v, want new_cve", alertsList)
	}
	if dur > 15*time.Minute {
		t.Fatalf("too slow for S8 target: %s", dur)
	}
}
