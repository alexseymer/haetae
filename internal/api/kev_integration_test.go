//go:build integration

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/store"
)

func seedKEVFindings(t *testing.T, st *store.Store, orgID, hostID uuid.UUID, imageID string, findings []store.Finding) {
	t.Helper()
	ctx := context.Background()
	if err := st.ReplaceContainers(ctx, orgID, hostID, []store.Container{
		{ContainerID: "ctr1", Name: "web", Image: "nginx:1", State: "running"},
	}, true); err != nil {
		t.Fatal(err)
	}
	finished := time.Now().UTC()
	if _, err := st.SaveSbom(ctx, orgID, store.SaveSbomInput{
		HostID: hostID, ContainerID: "ctr1", Image: "nginx:1", ImageID: imageID,
		Trigger: "start", ToolVersion: "syft@1", FinishedAt: &finished,
		Packages: []store.SbomPackage{{Name: "openssl", Version: "1.0", Type: "deb"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetMatchState(ctx, orgID, imageID, store.MatchOK, "", &finished); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceFindings(ctx, orgID, imageID, findings); err != nil {
		t.Fatal(err)
	}
}

func findingFlags(t *testing.T, c *client, hostID string) map[string]bool {
	t.Helper()
	var resp struct {
		Containers []struct {
			ContainerID string `json:"containerId"`
			Findings    []struct {
				VulnID         string `json:"vulnId"`
				KnownExploited bool   `json:"knownExploited"`
			} `json:"findings"`
		} `json:"containers"`
	}
	if s := c.get("/api/hosts/"+hostID+"/vulnerabilities", &resp); s != http.StatusOK {
		t.Fatalf("vulnerabilities: %d", s)
	}
	out := map[string]bool{}
	for _, ct := range resp.Containers {
		if ct.ContainerID != "ctr1" {
			continue
		}
		for _, f := range ct.Findings {
			out[f.VulnID] = f.KnownExploited
		}
	}
	return out
}

func TestKnownExploitedFlagIsGlobal(t *testing.T) {
	f := newSecurityFixture(t, true)
	ctx := context.Background()
	seedKEVFindings(t, f.e.st, f.org.ID, f.host.ID, "sha256:kev1", []store.Finding{
		{VulnID: "CVE-2024-1111", Package: "openssl", Version: "1.0", Severity: store.FindingCritical, Description: "exploited"},
		{VulnID: "CVE-2024-2222", Package: "zlib", Version: "1.0", Severity: store.FindingHigh, Description: "not in catalogue"},
		{VulnID: "GHSA-xxxx-yyyy-zzzz", Package: "leftpad", Version: "1.0", Severity: store.FindingLow, Description: "not a cve"},
	})
	seedKEVFindings(t, f.e.st, f.otherH.OrgID, f.otherH.ID, "sha256:kev2", []store.Finding{
		{VulnID: "CVE-2024-1111", Package: "openssl", Version: "1.0", Severity: store.FindingCritical, Description: "exploited"},
		{VulnID: "GHSA-xxxx-yyyy-zzzz", Package: "leftpad", Version: "1.0", Severity: store.FindingLow, Description: "not a cve"},
	})
	added := time.Date(2024, 1, 15, 0, 0, 0, 0, time.UTC)
	if err := f.e.st.ReplaceKEV(ctx, []store.KEVEntry{{CVEID: "CVE-2024-1111", DateAdded: added}}); err != nil {
		t.Fatal(err)
	}

	own := findingFlags(t, f.admin, f.host.ID.String())
	if !own["CVE-2024-1111"] || own["CVE-2024-2222"] || own["GHSA-xxxx-yyyy-zzzz"] {
		t.Fatalf("org flags = %v", own)
	}
	other := findingFlags(t, f.other, f.otherH.ID.String())
	if !other["CVE-2024-1111"] || other["GHSA-xxxx-yyyy-zzzz"] {
		t.Fatalf("other org flags = %v", other)
	}
}

// rawKnownExploited returns the raw JSON value of knownExploited per vuln id,
// so that null (unknown) can be told from false (not in the catalogue).
func rawKnownExploited(t *testing.T, c *client, hostID string) map[string]string {
	t.Helper()
	var resp struct {
		Containers []struct {
			ContainerID string `json:"containerId"`
			Findings    []struct {
				VulnID         string          `json:"vulnId"`
				KnownExploited json.RawMessage `json:"knownExploited"`
			} `json:"findings"`
		} `json:"containers"`
	}
	if s := c.get("/api/hosts/"+hostID+"/vulnerabilities", &resp); s != http.StatusOK {
		t.Fatalf("vulnerabilities: %d", s)
	}
	out := map[string]string{}
	for _, ct := range resp.Containers {
		for _, f := range ct.Findings {
			out[f.VulnID] = string(f.KnownExploited)
		}
	}
	return out
}

// TestKnownExploitedIsUnknownWithoutACatalogue: with no catalogue loaded (the
// feature is off, or the first download has not worked) "not known exploited"
// would be a claim nobody checked. The field is null, never false, until a
// catalogue is there; then it is true or false.
func TestKnownExploitedIsUnknownWithoutACatalogue(t *testing.T) {
	f := newSecurityFixture(t, true)
	ctx := context.Background()
	seedKEVFindings(t, f.e.st, f.org.ID, f.host.ID, "sha256:kev3", []store.Finding{
		{VulnID: "CVE-2024-1111", Package: "openssl", Version: "1.0", Severity: store.FindingCritical, Description: "a"},
		{VulnID: "CVE-2024-2222", Package: "zlib", Version: "1.0", Severity: store.FindingHigh, Description: "b"},
	})
	for id, v := range rawKnownExploited(t, f.admin, f.host.ID.String()) {
		if v != "null" {
			t.Fatalf("%s: knownExploited = %s without a catalogue, want null", id, v)
		}
	}
	added := time.Date(2024, 1, 15, 0, 0, 0, 0, time.UTC)
	if err := f.e.st.ReplaceKEV(ctx, []store.KEVEntry{{CVEID: "CVE-2024-1111", DateAdded: added}}); err != nil {
		t.Fatal(err)
	}
	got := rawKnownExploited(t, f.admin, f.host.ID.String())
	if got["CVE-2024-1111"] != "true" || got["CVE-2024-2222"] != "false" {
		t.Fatalf("with a catalogue: %v, want true and false", got)
	}
}
