//go:build integration

package operator_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/alexseymer/haetae/internal/operator"
	"github.com/alexseymer/haetae/internal/store"
)

// seedWebFindings gives the running container web one successful scan with a
// critical and a high finding.
func seedWebFindings(t *testing.T, e *env) {
	t.Helper()
	ctx := context.Background()
	if _, err := e.s.SaveSbom(ctx, e.org.ID, store.SaveSbomInput{
		HostID: e.host.ID, ContainerID: e.okC, Image: "nginx", ImageID: "sha256:web",
		Trigger: "start", Packages: []store.SbomPackage{{Name: "libfoo", Version: "1.0.0", Type: "apk"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.ReplaceFindings(ctx, e.org.ID, "sha256:web", []store.Finding{
		{VulnID: "CVE-2026-ACC", Package: "libfoo", Version: "1.0.0", Severity: store.FindingCritical},
		{VulnID: "CVE-2026-OPEN", Package: "libbar", Version: "2.0.0", Severity: store.FindingHigh},
	}); err != nil {
		t.Fatal(err)
	}
}

func digestTexts(d operator.Digest) []string {
	out := make([]string, 0, len(d.Statements))
	for _, s := range d.Statements {
		out = append(out, s.Text)
	}
	return out
}

func hasText(texts []string, sub string) bool {
	for _, t := range texts {
		if strings.Contains(t, sub) {
			return true
		}
	}
	return false
}

// A covered critical finding leaves the severity counts and is said as accepted.
func TestSecurityDigestAcceptedRiskNotCounted(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	seedWebFindings(t, e)
	if _, err := e.s.ForOrg(e.org.ID).CreateVulnException(ctx, store.VulnException{
		OrgID: e.org.ID, VulnID: "CVE-2026-ACC", Reason: "not reachable", CreatedBy: e.approver.ID,
		ExpiresAt: time.Now().Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	d, err := e.svc(nil).RuleSecurityDigest(ctx, e.org.ID, operator.SecurityScope{})
	if err != nil {
		t.Fatal(err)
	}
	texts := digestTexts(d)
	if !hasText(texts, "0 critical and 1 high vulnerabilities are open") {
		t.Fatalf("counts still include the accepted finding: %q", texts)
	}
	if !hasText(texts, "1 finding covered by an accepted risk is not counted.") {
		t.Fatalf("accepted sentence missing: %q", texts)
	}
}

// Without an accepted risk the digest counts everything and says nothing about
// accepted risks.
func TestSecurityDigestNoAcceptedSentenceWithoutAcceptedRisk(t *testing.T) {
	e := newEnv(t)
	seedWebFindings(t, e)
	d, err := e.svc(nil).RuleSecurityDigest(context.Background(), e.org.ID, operator.SecurityScope{})
	if err != nil {
		t.Fatal(err)
	}
	texts := digestTexts(d)
	if !hasText(texts, "1 critical and 1 high vulnerabilities are open") {
		t.Fatalf("counts wrong without accepted risks: %q", texts)
	}
	if hasText(texts, "accepted") {
		t.Fatalf("accepted sentence shown with no accepted risk: %q", texts)
	}
}
