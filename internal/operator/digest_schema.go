package operator

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/alexseymer/haetae/internal/operator/provider"
)

// Digest output that fails schema or evidence checks becomes this reason and
// never a made-up AI digest. The rule digest is returned instead.
const reasonInvalidModelOutput = "digest unavailable: invalid model output"

var errInvalidModelOutput = errors.New(reasonInvalidModelOutput)

// DigestJSONSchema is the JSON Schema sent as response_format for digest calls
// on OpenAI-compatible endpoints. Keep in sync with wireDigest / parseDigest.
var DigestJSONSchema = json.RawMessage(`{
  "type": "object",
  "properties": {
    "statements": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "text": { "type": "string" },
          "evidence": {
            "type": "array",
            "items": { "type": "string" }
          }
        },
        "required": ["text", "evidence"],
        "additionalProperties": false
      }
    }
  },
  "required": ["statements"],
  "additionalProperties": false
}`)

// digestResponseFormat is attached to every digest Complete call.
func digestResponseFormat() *provider.ResponseFormat {
	return &provider.ResponseFormat{
		Name:   "digest",
		Schema: DigestJSONSchema,
		Strict: true,
	}
}

// wireDigest is the model output for a Digest: statements only.
type wireDigest struct {
	Statements []wireStatement `json:"statements"`
}

// parseDigest strictly parses digest model text: at most 32 KB, the first JSON
// object, unknown fields and wrong types rejected. Non-whitespace after the
// first object is rejected. Unlike parseAnswer it does not accept an "actions"
// field.
func parseDigest(text string) (wireDigest, error) {
	if len(text) > maxAnswerBytes {
		return wireDigest{}, fmt.Errorf("%w: answer too large", ErrBadResponse)
	}
	i := strings.IndexByte(text, '{')
	if i < 0 {
		return wireDigest{}, fmt.Errorf("%w: no JSON object", ErrBadResponse)
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(text[i:])))
	dec.DisallowUnknownFields()
	var w wireDigest
	if err := dec.Decode(&w); err != nil {
		return wireDigest{}, fmt.Errorf("%w: %w", ErrBadResponse, err)
	}
	var rest json.RawMessage
	if err := dec.Decode(&rest); err != io.EOF {
		if err == nil {
			return wireDigest{}, fmt.Errorf("%w: trailing content after JSON object", ErrBadResponse)
		}
		return wireDigest{}, fmt.Errorf("%w: trailing content after JSON object", ErrBadResponse)
	}
	return w, nil
}

// validateDigest keeps every statement only when all of them cite at least one
// evidence id that belongs to this conversation. Any empty evidence list, any
// unknown id, or any empty text rejects the whole reply (no drop-and-continue).
func validateDigest(c *conv, in []wireStatement) ([]Statement, []Evidence, error) {
	if len(in) == 0 {
		return nil, nil, errNoStatements
	}
	used := map[string]bool{}
	var kept []Statement
	for _, st := range in {
		text := cleanText(st.Text, maxStatementLen)
		if text == "" {
			return nil, nil, fmt.Errorf("%w: empty statement text", errInvalidModelOutput)
		}
		if len(st.Evidence) == 0 {
			return nil, nil, fmt.Errorf("%w: statement without evidence", errInvalidModelOutput)
		}
		ids := validIDs(c, st.Evidence)
		if len(ids) == 0 {
			return nil, nil, fmt.Errorf("%w: statement without evidence", errInvalidModelOutput)
		}
		if len(ids) != len(dedupe(st.Evidence)) {
			return nil, nil, fmt.Errorf("%w: missing evidence id", errInvalidModelOutput)
		}
		kept = append(kept, Statement{Text: text, Evidence: ids})
		for _, id := range ids {
			used[id] = true
		}
	}
	var cited []Evidence
	for _, e := range c.evs {
		if used[e.ID] {
			cited = append(cited, e.Evidence)
		}
	}
	return kept, cited, nil
}

// CheckDigestOutput parses and strictly validates digest model text against
// known evidence ids. Used by the evaluation set; production digests use the
// same parseDigest and validateDigest path.
func CheckDigestOutput(text string, evidenceIDs []string) ([]Statement, error) {
	w, err := parseDigest(text)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errInvalidModelOutput, err)
	}
	c := &conv{}
	for _, id := range evidenceIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		c.evs = append(c.evs, &evRec{Evidence: Evidence{ID: id}})
	}
	kept, _, err := validateDigest(c, w.Statements)
	return kept, err
}
