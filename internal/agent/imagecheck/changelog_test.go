package imagecheck

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/alexseymer/haetae/internal/agent/dockerapi"
)

func configWithLabels(source, version string) []byte {
	body, err := json.Marshal(map[string]any{
		"created": "2026-01-01T00:00:00Z",
		"config": map[string]any{
			"Labels": map[string]string{
				"org.opencontainers.image.source":  source,
				"org.opencontainers.image.version": version,
			},
		},
	})
	if err != nil {
		panic(err)
	}
	return body
}

func TestLabelsFromConfig(t *testing.T) {
	longSource := "https://example.com/" + strings.Repeat("a", 400)
	runeSource := "https://example.com/" + strings.Repeat("a", 279) + "é" + "zzz"
	runeVersion := strings.Repeat("v", 299) + "é" + "tail"

	tests := []struct {
		name        string
		source      string
		version     string
		wantSource  string
		wantVersion string
	}{
		{
			name:        "reads labels",
			source:      "https://github.com/acme/app",
			version:     "1.2.3",
			wantSource:  "https://github.com/acme/app",
			wantVersion: "1.2.3",
		},
		{
			name:        "drops http",
			source:      "http://github.com/acme/app",
			version:     "1.2.3",
			wantSource:  "",
			wantVersion: "1.2.3",
		},
		{
			name:        "drops userinfo",
			source:      "https://user:pass@github.com/acme/app",
			version:     "1.2.3",
			wantSource:  "",
			wantVersion: "1.2.3",
		},
		{
			name:        "cuts over-long source",
			source:      longSource,
			version:     "1",
			wantSource:  longSource[:maxChangelogBytes],
			wantVersion: "1",
		},
		{
			name:        "cuts over-long version on a rune boundary",
			source:      "https://example.com/app",
			version:     runeVersion,
			wantSource:  "https://example.com/app",
			wantVersion: strings.Repeat("v", 299),
		},
		{
			name:        "drops a version with a NUL byte",
			source:      "https://github.com/acme/app",
			version:     "1.2.3\x00",
			wantSource:  "https://github.com/acme/app",
			wantVersion: "",
		},
		{
			name:        "drops a version with a newline",
			source:      "https://github.com/acme/app",
			version:     "1.2\n3",
			wantSource:  "https://github.com/acme/app",
			wantVersion: "",
		},
		{
			name:        "drops a source with a control character",
			source:      "https://example.com/a\x00b",
			version:     "1.0",
			wantSource:  "",
			wantVersion: "1.0",
		},
		{
			name:        "cuts source on a rune boundary",
			source:      runeSource,
			version:     "1",
			wantSource:  "https://example.com/" + strings.Repeat("a", 279),
			wantVersion: "1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotSource, gotVersion := labelsFromConfig(configWithLabels(tt.source, tt.version))
			if gotSource != tt.wantSource || gotVersion != tt.wantVersion {
				t.Fatalf("source=%q version=%q, want source=%q version=%q", gotSource, gotVersion, tt.wantSource, tt.wantVersion)
			}
			if len(gotSource) > maxChangelogBytes || len(gotVersion) > maxChangelogBytes {
				t.Fatalf("over 300 bytes: source %d version %d", len(gotSource), len(gotVersion))
			}
			if !utf8.ValidString(gotSource) || !utf8.ValidString(gotVersion) {
				t.Fatal("cut split a rune")
			}
		})
	}
}

func TestCheckCopiesOCILabels(t *testing.T) {
	configJSON := configWithLabels("https://github.com/acme/app", "1.2.3")
	configDigest := "sha256:" + sha256hex(configJSON)
	manifest := []byte(fmt.Sprintf(
		`{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","config":{"digest":%q,"size":%d},"layers":[]}`,
		configDigest, len(configJSON)))
	manifestDigest := "sha256:" + sha256hex(manifest)

	mux := http.NewServeMux()
	mux.HandleFunc("/v2/app/manifests/1.0", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
		w.Header().Set("Docker-Content-Digest", manifestDigest)
		_, _ = w.Write(manifest)
	})
	mux.HandleFunc("/v2/app/blobs/"+configDigest, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(configJSON)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	c := &Checker{
		Registry: &RegistryClient{HTTP: srv.Client(), Timeout: 5 * time.Second},
	}
	cand := c.one(context.Background(), dockerapi.ContainerSummary{
		ID: "c1", Image: host + "/app:1.0",
	}, &roundState{})
	if cand.GetStatus() != "ok" {
		t.Fatalf("status=%s err=%s", cand.GetStatus(), cand.GetError())
	}
	if cand.GetSourceUrl() != "https://github.com/acme/app" || cand.GetVersion() != "1.2.3" {
		t.Fatalf("source=%q version=%q", cand.GetSourceUrl(), cand.GetVersion())
	}
}
