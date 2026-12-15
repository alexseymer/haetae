//go:build integration

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/alexseymer/haetae/internal/store"
)

func TestContainerSBOMDownload(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	org, admin := e.addOrgWithUser("sbom-org", "admin@sbom.test", "admin")
	otherOrg, other := e.addOrgWithUser("sbom-other", "admin@sbomother.test", "admin")
	host := e.addHost(org.ID, "sbom-host")
	otherHost := e.addHost(otherOrg.ID, "sbom-other-host")

	if err := e.st.ReplaceContainers(ctx, org.ID, host.ID, []store.Container{
		{ContainerID: "ctr1", Name: "web", Image: "nginx:1", State: "running"},
	}, true); err != nil {
		t.Fatal(err)
	}
	path := "/api/hosts/" + host.ID.String() + "/containers/ctr1/sbom"

	// No scan yet: 404.
	if s, _, _ := admin.do(http.MethodGet, path, nil); s != http.StatusNotFound {
		t.Fatalf("no scan: status %d, want 404", s)
	}

	finished := time.Now().UTC().Truncate(time.Second)
	imageID := "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	if _, err := e.st.SaveSbom(ctx, org.ID, store.SaveSbomInput{
		HostID: host.ID, ContainerID: "ctr1", Image: "nginx:1", ImageID: imageID,
		Trigger: "start", ToolVersion: "syft-1", FinishedAt: &finished,
		Packages: []store.SbomPackage{
			{Name: "zlib", Version: "1.3", Type: "apk", PURL: "pkg:apk/alpine/zlib@1.3"},
			{Name: "libfoo", Version: "1.0.0", Type: "apk", PURL: "pkg:apk/alpine/libfoo@1.0.0"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	s, hdr, body := admin.do(http.MethodGet, path, nil)
	if s != http.StatusOK {
		t.Fatalf("sbom: status %d body %s", s, body)
	}
	if ct := hdr.Get("Content-Type"); ct != "application/vnd.cyclonedx+json" {
		t.Fatalf("Content-Type = %q", ct)
	}
	if cd := hdr.Get("Content-Disposition"); cd != `attachment; filename="sbom-abcdef012345.cdx.json"` {
		t.Fatalf("Content-Disposition = %q", cd)
	}
	var doc struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Name string `json:"name"`
			PURL string `json:"purl"`
		} `json:"components"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("body is not JSON: %v\n%s", err, body)
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.5" {
		t.Fatalf("doc = %+v", doc)
	}
	if len(doc.Components) != 2 || !strings.HasPrefix(doc.Components[0].PURL, "pkg:apk/alpine/libfoo") {
		t.Fatalf("components = %+v, want 2 sorted by purl", doc.Components)
	}

	// Another organisation's host is not found.
	otherPath := "/api/hosts/" + otherHost.ID.String() + "/containers/ctr1/sbom"
	if s, _, _ := other.do(http.MethodGet, path, nil); s != http.StatusNotFound {
		t.Fatalf("cross-org download: status %d, want 404", s)
	}
	if s, _, _ := admin.do(http.MethodGet, otherPath, nil); s != http.StatusNotFound {
		t.Fatalf("cross-org host via admin: status %d, want 404", s)
	}
}
