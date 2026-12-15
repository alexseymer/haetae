//go:build integration

package alerts_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/alerts"
	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/store/storetest"
)

// An accepted risk covering a new critical finding keeps new_cve quiet; once
// the record is revoked the finding is new again from the revocation, and the
// alert appears on the next evaluation.
func TestNewCVEAcceptedRiskRevokedAlertsOnNextEvaluation(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, err := s.CreateOrg(ctx, "accepted-org")
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := s.CreateEnrollmentToken(ctx, org.ID, "h", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h, err := s.EnrollHost(ctx, tok, store.HostInfo{Hostname: "h1"}, func(uuid.UUID) (string, error) {
		return "serial-accepted", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkSeen(ctx, h.ID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	started := time.Now().UTC().Add(-time.Hour)
	if err := s.ReplaceContainers(ctx, org.ID, h.ID, []store.Container{{
		ContainerID: "web1", Name: "web", State: "running", Image: "app:1", StartedAt: &started,
	}}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveSbom(ctx, org.ID, store.SaveSbomInput{
		HostID: h.ID, ContainerID: "web1", Image: "app:1", ImageID: "sha256:app",
		Trigger: "start", Packages: []store.SbomPackage{{Name: "libfoo", Version: "1.0.0", Type: "apk"}},
	}); err != nil {
		t.Fatal(err)
	}
	user, err := s.CreateUser(ctx, org.ID, uuid.NewString()+"@accepted.test", "hash", "admin")
	if err != nil {
		t.Fatal(err)
	}
	scoped := s.ForOrg(org.ID)
	now := time.Now().UTC()
	exc, err := scoped.CreateVulnException(ctx, store.VulnException{
		OrgID: org.ID, VulnID: "CVE-2024-ACC", Reason: "not reachable", CreatedBy: user.ID,
		ExpiresAt: now.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	eval := alerts.NewEvaluator(s, alerts.NopNotifier{}, alerts.Config{Interval: time.Minute}, nil)
	eval.EvaluateOnce(ctx) // first evaluation: the watermark moves past the backlog
	time.Sleep(20 * time.Millisecond)

	// The covered critical finding and an uncovered one arrive together.
	if err := s.ReplaceFindings(ctx, org.ID, "sha256:app", []store.Finding{
		{VulnID: "CVE-2024-ACC", Package: "libfoo", Version: "1.0.0", Severity: store.FindingCritical},
		{VulnID: "CVE-2024-OPEN", Package: "libfoo", Version: "1.0.0", Severity: store.FindingCritical},
	}); err != nil {
		t.Fatal(err)
	}
	eval.EvaluateOnce(ctx)
	firing, err := s.ListFiringAlerts(ctx, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(firing) != 1 || firing[0].DedupeKey != "new_cve|web1|CVE-2024-OPEN" {
		t.Fatalf("covered finding must not alert; alerts = %+v", firing)
	}

	// Revoke the accepted risk. The covered finding is now fresh from the
	// revocation, so it alerts on this evaluation.
	time.Sleep(20 * time.Millisecond)
	if err := scoped.RevokeVulnException(ctx, exc.ID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	eval.EvaluateOnce(ctx)
	firing, err = s.ListFiringAlerts(ctx, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	for _, a := range firing {
		keys[a.DedupeKey] = true
	}
	if len(firing) != 2 || !keys["new_cve|web1|CVE-2024-ACC"] || !keys["new_cve|web1|CVE-2024-OPEN"] {
		t.Fatalf("revoked accepted risk must alert on the next evaluation; alerts = %+v", firing)
	}
}
