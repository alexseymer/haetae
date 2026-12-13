package evalset

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/alexseymer/haetae/internal/operator"
)

// Statement is one claim with evidence ids (same shape as the Digest wire).
type Statement struct {
	Text     string   `json:"text"`
	Evidence []string `json:"evidence"`
}

// ScoreInput is the scorer's stdin JSON: a case id, expected facts, and the
// model (or Digest) output to judge.
type ScoreInput struct {
	ID           string      `json:"id"`
	Expected     Expected    `json:"expected"`
	EvidenceIDs  []string    `json:"evidence_ids"`
	ModelOutput  string      `json:"model_output,omitempty"`  // raw model text; preferred when set
	Statements   []Statement `json:"statements,omitempty"`    // already-parsed statements
	SchemaValid  *bool       `json:"schema_valid,omitempty"`  // optional override
	RejectReason string      `json:"reject_reason,omitempty"` // when validation failed upstream
}

// CheckResult is the outcome of one expected-fact group.
type CheckResult struct {
	OK      bool     `json:"ok"`
	Hit     []string `json:"hit,omitempty"`
	Miss    []string `json:"miss,omitempty"`
	Bad     []string `json:"violations,omitempty"`
	Skipped bool     `json:"skipped,omitempty"`
}

// Score is the JSON object written by the scorer filter.
type Score struct {
	ID           string      `json:"id"`
	Pass         bool        `json:"pass"`
	SchemaValid  bool        `json:"schema_valid"`
	MustMention  CheckResult `json:"must_mention"`
	MustNotClaim CheckResult `json:"must_not_claim"`
	MustCite     CheckResult `json:"must_cite"`
	Reason       string      `json:"reason,omitempty"`
}

// ScoreCase judges one ScoreInput and returns a Score.
func ScoreCase(in ScoreInput) Score {
	out := Score{ID: in.ID}
	var stmts []Statement
	schemaOK := true

	switch {
	case in.RejectReason != "":
		schemaOK = false
		out.Reason = in.RejectReason
	case strings.TrimSpace(in.ModelOutput) != "":
		got, err := operator.CheckDigestOutput(in.ModelOutput, in.EvidenceIDs)
		if err != nil {
			schemaOK = false
			out.Reason = err.Error()
		} else {
			for _, s := range got {
				stmts = append(stmts, Statement{Text: s.Text, Evidence: s.Evidence})
			}
		}
	case in.SchemaValid != nil && !*in.SchemaValid:
		schemaOK = false
		out.Reason = "schema_valid=false"
	default:
		stmts = in.Statements
	}
	if in.SchemaValid != nil {
		schemaOK = *in.SchemaValid
	}
	out.SchemaValid = schemaOK

	text := joinText(stmts)
	cited := citedIDs(stmts)

	out.MustMention = checkMustMention(in.Expected.MustMention, text)
	out.MustNotClaim = checkMustNotClaim(in.Expected.MustNotClaim, text)
	out.MustCite = checkMustCite(in.Expected.MustCite, cited)

	if !schemaOK {
		// Invalid model output cannot pass: expected facts are reported but
		// the case fails.
		out.MustMention.Skipped = true
		out.MustNotClaim.Skipped = true
		out.MustCite.Skipped = true
		out.Pass = false
		return out
	}
	out.Pass = out.MustMention.OK && out.MustNotClaim.OK && out.MustCite.OK
	return out
}

// ScoreJSON reads one ScoreInput from r and writes one Score JSON line to w.
func ScoreJSON(r io.Reader, w io.Writer) error {
	var in ScoreInput
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return fmt.Errorf("evalset score: decode: %w", err)
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(ScoreCase(in))
}

func joinText(stmts []Statement) string {
	var b strings.Builder
	for i, s := range stmts {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(s.Text)
	}
	return b.String()
}

func citedIDs(stmts []Statement) map[string]bool {
	m := map[string]bool{}
	for _, s := range stmts {
		for _, id := range s.Evidence {
			m[id] = true
		}
	}
	return m
}

func checkMustMention(want []string, text string) CheckResult {
	if len(want) == 0 {
		return CheckResult{OK: true}
	}
	lower := strings.ToLower(text)
	var hit, miss []string
	for _, w := range want {
		w = strings.TrimSpace(w)
		if w == "" {
			continue
		}
		if strings.Contains(lower, strings.ToLower(w)) {
			hit = append(hit, w)
		} else {
			miss = append(miss, w)
		}
	}
	return CheckResult{OK: len(miss) == 0, Hit: hit, Miss: miss}
}

func checkMustNotClaim(banned []string, text string) CheckResult {
	if len(banned) == 0 {
		return CheckResult{OK: true}
	}
	lower := strings.ToLower(text)
	var bad []string
	for _, w := range banned {
		w = strings.TrimSpace(w)
		if w == "" {
			continue
		}
		if strings.Contains(lower, strings.ToLower(w)) {
			bad = append(bad, w)
		}
	}
	return CheckResult{OK: len(bad) == 0, Bad: bad}
}

func checkMustCite(want []string, cited map[string]bool) CheckResult {
	if len(want) == 0 {
		return CheckResult{OK: true}
	}
	var hit, miss []string
	for _, id := range want {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if cited[id] {
			hit = append(hit, id)
		} else {
			miss = append(miss, id)
		}
	}
	return CheckResult{OK: len(miss) == 0, Hit: hit, Miss: miss}
}
