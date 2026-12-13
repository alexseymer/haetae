// Package evalset is the Digest model evaluation set: fixtures, a scorer that
// works as a filter, and a runner for the fake provider or a live endpoint.
package evalset

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Expected facts for one case. Strings are matched case-insensitively as
// substrings of the joined statement text (must_mention / must_not_claim) or
// as exact evidence ids (must_cite).
type Expected struct {
	MustMention  []string `json:"must_mention"`
	MustNotClaim []string `json:"must_not_claim"`
	MustCite     []string `json:"must_cite"`
}

// EvidenceRec is one evidence record handed to the model (and listed as a
// known id for validation).
type EvidenceRec struct {
	ID      string         `json:"evidence_id"`
	Kind    string         `json:"kind"`
	Title   string         `json:"title,omitempty"`
	Summary string         `json:"summary,omitempty"`
	Data    map[string]any `json:"data,omitempty"`
}

// Case is one labelled Digest fixture.
type Case struct {
	ID           string        `json:"id"`
	Kind         string        `json:"kind"` // logs | security
	System       string        `json:"system,omitempty"`
	Task         string        `json:"task"`
	Evidence     []EvidenceRec `json:"evidence"`
	Expected     Expected      `json:"expected"`
	FakeResponse string        `json:"fake_response"` // deterministic model text for the fake provider
}

// LoadCases reads every *.json file in dir (non-recursive), sorted by name.
func LoadCases(dir string) ([]Case, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	out := make([]Case, 0, len(names))
	for _, name := range names {
		c, err := LoadCase(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// LoadCase reads one case file.
func LoadCase(path string) (Case, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Case{}, err
	}
	var c Case
	if err := json.Unmarshal(b, &c); err != nil {
		return Case{}, fmt.Errorf("%s: %w", path, err)
	}
	if c.ID == "" {
		return Case{}, fmt.Errorf("%s: missing id", path)
	}
	if c.Kind != "logs" && c.Kind != "security" {
		return Case{}, fmt.Errorf("%s: kind must be logs or security", path)
	}
	if len(c.Evidence) == 0 {
		return Case{}, fmt.Errorf("%s: evidence required", path)
	}
	if strings.TrimSpace(c.FakeResponse) == "" {
		return Case{}, fmt.Errorf("%s: fake_response required", path)
	}
	for i, e := range c.Evidence {
		if e.ID == "" {
			return Case{}, fmt.Errorf("%s: evidence[%d] missing evidence_id", path, i)
		}
	}
	return c, nil
}

// EvidenceIDs returns the evidence_id list of c.
func (c Case) EvidenceIDs() []string {
	ids := make([]string, len(c.Evidence))
	for i, e := range c.Evidence {
		ids[i] = e.ID
	}
	return ids
}

// UserPayload is the JSON user message body for the Digest call.
func (c Case) UserPayload() (string, error) {
	items := make([]map[string]any, 0, len(c.Evidence))
	for _, e := range c.Evidence {
		m := map[string]any{
			"evidence_id": e.ID,
			"kind":        e.Kind,
		}
		if e.Title != "" {
			m["title"] = e.Title
		}
		if e.Summary != "" {
			m["summary"] = e.Summary
		}
		if len(e.Data) > 0 {
			m["data"] = e.Data
		}
		items = append(items, m)
	}
	b, err := json.Marshal(map[string]any{
		"task":     c.Task,
		"evidence": items,
	})
	if err != nil {
		return "", err
	}
	return string(b), nil
}
