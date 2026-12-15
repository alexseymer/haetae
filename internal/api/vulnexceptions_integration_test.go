//go:build integration

package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/alexseymer/haetae/internal/store"
)

const riskImage = "sha256:risk1"

// seedRiskFinding gives ctr1 of the fixture's Host one scanned image with one
// critical finding.
func seedRiskFinding(t *testing.T, f *securityFixture) {
	t.Helper()
	ctx := context.Background()
	finished := time.Now().UTC()
	if _, err := f.e.st.SaveSbom(ctx, f.org.ID, store.SaveSbomInput{
		HostID: f.host.ID, ContainerID: "ctr1", Image: "nginx:1", ImageID: riskImage,
		Trigger: "start", ToolVersion: "syft@1", FinishedAt: &finished,
		Packages: []store.SbomPackage{{Name: "openssl", Version: "1.0", Type: "deb"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.e.st.SetMatchState(ctx, f.org.ID, riskImage, store.MatchOK, "", &finished); err != nil {
		t.Fatal(err)
	}
	if err := f.e.st.ReplaceFindings(ctx, f.org.ID, riskImage, []store.Finding{{
		VulnID: "CVE-2024-0001", Package: "openssl", Version: "1.0", FixedVersion: "1.1",
		Severity: store.FindingCritical, Description: "bad",
	}}); err != nil {
		t.Fatal(err)
	}
}

// riskFinding returns the single finding of ctr1 as the vulnerabilities endpoint shows it.
func riskFinding(t *testing.T, c *client, hostID string) map[string]any {
	t.Helper()
	var resp struct {
		Containers []struct {
			ContainerID string           `json:"containerId"`
			Findings    []map[string]any `json:"findings"`
		} `json:"containers"`
	}
	if s := c.get("/api/hosts/"+hostID+"/vulnerabilities", &resp); s != http.StatusOK {
		t.Fatalf("vulnerabilities: %d", s)
	}
	for _, ct := range resp.Containers {
		if ct.ContainerID == "ctr1" && len(ct.Findings) == 1 {
			return ct.Findings[0]
		}
	}
	t.Fatal("no finding for ctr1")
	return nil
}

func TestVulnExceptionAcceptRevokeAndAudit(t *testing.T) {
	f := newSecurityFixture(t, true)
	seedRiskFinding(t, f)
	base := "/api/vuln-exceptions"
	valid := map[string]any{
		"vulnId": "CVE-2024-0001", "imageId": riskImage,
		"reason": "patched upstream soon", "expiresInDays": 30,
	}

	if s := f.member.post(base, valid, nil); s != http.StatusForbidden {
		t.Fatalf("member create: %d, want 403", s)
	}
	bad := []map[string]any{
		{"vulnId": "CV", "reason": "long enough", "expiresInDays": 30},
		{"vulnId": "CVE-2024-0001", "reason": "no", "expiresInDays": 30},
		{"vulnId": "CVE-2024-0001", "reason": "long enough", "expiresInDays": 0},
		{"vulnId": "CVE-2024-0001", "reason": "long enough", "expiresInDays": 366},
		{"vulnId": "CVE-2024-0001", "reason": "long enough", "expiresInDays": 30, "hostId": "not-a-uuid"},
	}
	for i, b := range bad {
		if s := f.admin.post(base, b, nil); s != http.StatusBadRequest {
			t.Fatalf("invalid request %d: %d, want 400", i, s)
		}
	}
	otherHost := map[string]any{
		"vulnId": "CVE-2024-0001", "reason": "long enough", "expiresInDays": 30,
		"hostId": f.otherH.ID.String(),
	}
	if s := f.admin.post(base, otherHost, nil); s != http.StatusNotFound {
		t.Fatalf("host of another organisation: %d, want 404", s)
	}

	var created struct {
		ID     string `json:"id"`
		Scope  string `json:"scope"`
		Active bool   `json:"active"`
	}
	if s := f.admin.post(base, valid, &created); s != http.StatusCreated {
		t.Fatalf("admin create: %d", s)
	}
	if created.Scope != "image" || !created.Active {
		t.Fatalf("created = %+v", created)
	}

	got := riskFinding(t, f.member, f.host.ID.String())
	if got["accepted"] != true || got["exceptionId"] != created.ID || got["acceptedUntil"] == nil {
		t.Fatalf("covered finding not marked accepted: %v", got)
	}

	var list struct {
		Exceptions []map[string]any `json:"exceptions"`
	}
	if s := f.member.get(base, &list); s != http.StatusOK || len(list.Exceptions) != 1 {
		t.Fatalf("list: %d %v", s, list.Exceptions)
	}

	if s, _, _ := f.member.do(http.MethodDelete, base+"/"+created.ID, map[string]any{}); s != http.StatusForbidden {
		t.Fatalf("member revoke: %d, want 403", s)
	}
	if s, _, _ := f.other.do(http.MethodDelete, base+"/"+created.ID, map[string]any{}); s != http.StatusNotFound {
		t.Fatalf("other organisation revoke: %d, want 404", s)
	}
	if s, _, _ := f.admin.do(http.MethodDelete, base+"/"+created.ID, map[string]any{}); s != http.StatusNoContent {
		t.Fatalf("admin revoke: %d, want 204", s)
	}
	if s, _, _ := f.admin.do(http.MethodDelete, base+"/"+created.ID, map[string]any{}); s != http.StatusNotFound {
		t.Fatalf("second revoke: %d, want 404", s)
	}

	if got := riskFinding(t, f.member, f.host.ID.String()); got["accepted"] != false {
		t.Fatalf("revoked finding still accepted: %v", got)
	}
	if s := f.member.get(base, &list); s != http.StatusOK || len(list.Exceptions) != 0 {
		t.Fatalf("active list after revoke: %d %v", s, list.Exceptions)
	}
	var all struct {
		Exceptions []map[string]any `json:"exceptions"`
	}
	if s := f.admin.get(base+"?all=1", &all); s != http.StatusOK || len(all.Exceptions) != 1 {
		t.Fatalf("all=1: %d %v", s, all.Exceptions)
	}
	if all.Exceptions[0]["active"] != false || all.Exceptions[0]["revokedAt"] == nil {
		t.Fatalf("revoked record shown as active: %v", all.Exceptions[0])
	}

	for _, kind := range []string{"risk_accept", "risk_revoke"} {
		var audits struct {
			Entries []map[string]any `json:"entries"`
		}
		if s := f.admin.get("/api/audit?actionKind="+kind, &audits); s != http.StatusOK {
			t.Fatalf("audit %s: %d", kind, s)
		}
		if len(audits.Entries) != 1 {
			t.Fatalf("audit %s: %d entries, want 1", kind, len(audits.Entries))
		}
		e := audits.Entries[0]
		detail, _ := e["detail"].(map[string]any)
		if e["target"] != "CVE-2024-0001" || detail["scope"] != "image" || detail["days"] != float64(30) {
			t.Fatalf("audit %s entry = %v", kind, e)
		}
	}
}

func TestVulnExceptionHostAndEverywhereScope(t *testing.T) {
	f := newSecurityFixture(t, true)
	seedRiskFinding(t, f)
	base := "/api/vuln-exceptions"
	elsewhere := f.e.addHost(f.org.ID, "sec-host-2")

	onOther := map[string]any{
		"vulnId": "CVE-2024-0001", "hostId": elsewhere.ID.String(),
		"reason": "only the other host", "expiresInDays": 7,
	}
	if s := f.admin.post(base, onOther, nil); s != http.StatusCreated {
		t.Fatalf("host scope create: %d", s)
	}
	if got := riskFinding(t, f.admin, f.host.ID.String()); got["accepted"] != false {
		t.Fatalf("host-scoped risk covered another host: %v", got)
	}

	everywhere := map[string]any{
		"vulnId": "CVE-2024-0001", "reason": "accepted for every host", "expiresInDays": 7,
	}
	var created struct {
		Scope string `json:"scope"`
	}
	if s := f.admin.post(base, everywhere, &created); s != http.StatusCreated || created.Scope != "everywhere" {
		t.Fatalf("everywhere create: %d %+v", s, created)
	}
	if got := riskFinding(t, f.admin, f.host.ID.String()); got["accepted"] != true {
		t.Fatalf("everywhere risk not covering the finding: %v", got)
	}
}
