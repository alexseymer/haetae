package vuln

import (
	"encoding/json"
	"sort"
	"time"

	"github.com/alexseymer/haetae/internal/store"
)

// cdxComponent is one CycloneDX component; empty version and purl are omitted.
type cdxComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	PURL    string `json:"purl,omitempty"`
}

type cdxDocument struct {
	BOMFormat   string         `json:"bomFormat"`
	SpecVersion string         `json:"specVersion"`
	Version     int            `json:"version"`
	Metadata    cdxMetadata    `json:"metadata"`
	Components  []cdxComponent `json:"components"`
}

type cdxMetadata struct {
	Timestamp string `json:"timestamp"`
	Tools     struct {
		Components []cdxComponent `json:"components"`
	} `json:"tools"`
	Component cdxComponent `json:"component"`
}

// CycloneDX renders the packages of one image as a CycloneDX 1.5 JSON document.
// Components are sorted by purl, then name, so the output is stable.
func CycloneDX(imageRef, imageID string, created time.Time, pkgs []store.SbomPackage) ([]byte, error) {
	comps := make([]cdxComponent, 0, len(pkgs))
	for _, p := range pkgs {
		comps = append(comps, cdxComponent{
			Type:    "library",
			Name:    p.Name,
			Version: p.Version,
			PURL:    p.PURL,
		})
	}
	sort.SliceStable(comps, func(i, j int) bool {
		if comps[i].PURL != comps[j].PURL {
			return comps[i].PURL < comps[j].PURL
		}
		return comps[i].Name < comps[j].Name
	})

	doc := cdxDocument{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Metadata: cdxMetadata{
			Timestamp: created.UTC().Format(time.RFC3339),
			Component: cdxComponent{Type: "container", Name: imageRef, Version: imageID},
		},
		Components: comps,
	}
	doc.Metadata.Tools.Components = []cdxComponent{{Type: "application", Name: "haetae"}}
	return json.Marshal(doc)
}
