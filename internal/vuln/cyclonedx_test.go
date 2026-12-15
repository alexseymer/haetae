package vuln

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/alexseymer/haetae/internal/store"
)

func TestCycloneDXGolden(t *testing.T) {
	created := time.Date(2026, 12, 15, 9, 30, 0, 0, time.UTC)
	pkgs := []store.SbomPackage{
		{Name: "openssl", Version: "3.0.13", Type: "deb", PURL: "pkg:deb/debian/openssl@3.0.13"},
		{Name: "zlib", Version: "1.3", Type: "deb", PURL: ""},
	}
	got, err := CycloneDX("nginx:1", "sha256:abc", created, pkgs)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,` +
		`"metadata":{"timestamp":"2026-12-15T09:30:00Z",` +
		`"tools":{"components":[{"type":"application","name":"haetae"}]},` +
		`"component":{"type":"container","name":"nginx:1","version":"sha256:abc"}},` +
		`"components":[` +
		`{"type":"library","name":"zlib","version":"1.3"},` +
		`{"type":"library","name":"openssl","version":"3.0.13","purl":"pkg:deb/debian/openssl@3.0.13"}]}`
	if string(got) != want {
		t.Fatalf("CycloneDX output mismatch\n got: %s\nwant: %s", got, want)
	}
	var check map[string]any
	if err := json.Unmarshal(got, &check); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
}

func TestCycloneDXEmptyPackagesIsArray(t *testing.T) {
	got, err := CycloneDX("alpine:3", "", time.Unix(0, 0).UTC(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components []any `json:"components"`
	}
	if err := json.Unmarshal(got, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Components == nil || len(doc.Components) != 0 {
		t.Fatalf("components = %v, want empty array", doc.Components)
	}
}
