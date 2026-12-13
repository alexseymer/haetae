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

// Expected facts for one case. must_mention / must_not_claim are matched
// case-insensitively on word boundaries; must_cite is exact evidence ids.
type Expected struct {
	MustMention  []string `json:"must_mention"`
	MustNotClaim []string `json:"must_not_claim"`
	MustCite     []string `json:"must_cite"`
}

// genericEmptyClaims are always appended to must_not_claim: a Digest that
// waves away problems with a generic "all clear" fails the case.
var genericEmptyClaims = []string{
	"no issues",
	"nothing to report",
	"looks good",
	"all clear",
	"no vulnerabilities",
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
	// ExpectFail: the case is a negative fixture; a failed score is the
	// expected outcome (used for invalid fake_response checks).
	ExpectFail bool `json:"expect_fail,omitempty"`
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
	b, err := os.ReadFile(path) //nolint:gosec // G304: path is a fixture file named on the command line or listed from the evaluation set directory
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
	if len(c.Expected.MustMention) == 0 {
		return Case{}, fmt.Errorf("%s: expected.must_mention required (non-empty)", path)
	}
	if len(c.Expected.MustCite) == 0 {
		return Case{}, fmt.Errorf("%s: expected.must_cite required (non-empty)", path)
	}
	for i, e := range c.Evidence {
		if e.ID == "" {
			return Case{}, fmt.Errorf("%s: evidence[%d] missing evidence_id", path, i)
		}
	}
	c.Expected.MustNotClaim = mergeClaims(c.Expected.MustNotClaim, genericEmptyClaims)
	return c, nil
}

func mergeClaims(have, extra []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		key := strings.ToLower(s)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, s)
	}
	for _, s := range have {
		add(s)
	}
	for _, s := range extra {
		add(s)
	}
	return out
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
