package evalset_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/alexseymer/haetae/test/evalset"
)

func TestScoreRejectsInvalidModelOutput(t *testing.T) {
	ids := []string{"ev_1", "ev_2"}
	cases := []struct {
		name string
		out  string
	}{
		{"invalid JSON", `{"statements":[`},
		{"missing evidence id", `{"statements":[{"text":"x","evidence":["ev_1","ev_9"]}]}`},
		{"statement without evidence", `{"statements":[{"text":"x","evidence":[]}]}`},
		{"trailing text", `{"statements":[{"text":"x","evidence":["ev_1"]}]} trailing`},
	}
	for _, tc := range cases {
		sc := evalset.ScoreCase(evalset.ScoreInput{
			ID: tc.name, EvidenceIDs: ids,
			Expected:    evalset.Expected{MustCite: []string{"ev_1"}},
			ModelOutput: tc.out,
		})
		if sc.Pass || sc.SchemaValid {
			t.Errorf("%s: pass=%v schema_valid=%v reason=%q", tc.name, sc.Pass, sc.SchemaValid, sc.Reason)
		}
		if sc.Reason == "" || !strings.Contains(sc.Reason, "digest unavailable: invalid model output") {
			t.Errorf("%s: reason = %q", tc.name, sc.Reason)
		}
	}
}

func TestScoreSchemaValidOverrideCannotReviveInvalid(t *testing.T) {
	// schema_valid is no longer accepted as an input override; invalid output
	// stays failed even if a caller once tried to force schema_valid:true.
	raw, _ := json.Marshal(map[string]any{
		"id":            "revive",
		"evidence_ids":  []string{"ev_1"},
		"expected":      map[string]any{"must_cite": []string{"ev_1"}},
		"model_output":  `{"statements":[{"text":"x","evidence":[]}]}`,
		"schema_valid":  true,
		"reject_reason": "",
	})
	var buf bytes.Buffer
	if err := evalset.ScoreJSON(bytes.NewReader(raw), &buf); err != nil {
		// Unknown field schema_valid must be rejected by the filter, or if
		// ignored the score must still fail.
		if !strings.Contains(err.Error(), "schema_valid") {
			t.Fatalf("ScoreJSON: %v", err)
		}
		return
	}
	var sc evalset.Score
	if err := json.Unmarshal(buf.Bytes(), &sc); err != nil {
		t.Fatal(err)
	}
	if sc.Pass || sc.SchemaValid {
		t.Fatalf("schema_valid override revived invalid output: %+v", sc)
	}
}

func TestScoreWordBoundaryAndNegation(t *testing.T) {
	ids := []string{"ev_1"}
	valid := `{"statements":[{"text":"container unhealthy; not insecure after patch","evidence":["ev_1"]}]}`
	sc := evalset.ScoreCase(evalset.ScoreInput{
		ID: "wb", EvidenceIDs: ids, ModelOutput: valid,
		Expected: evalset.Expected{
			MustMention:  []string{"unhealthy"},
			MustNotClaim: []string{"healthy", "insecure", "secure"},
			MustCite:     []string{"ev_1"},
		},
	})
	if !sc.Pass {
		t.Fatalf("word-boundary score = %+v", sc)
	}
	// "healthy" must not match inside "unhealthy".
	sc2 := evalset.ScoreCase(evalset.ScoreInput{
		ID: "wb-healthy", EvidenceIDs: ids,
		ModelOutput: `{"statements":[{"text":"still unhealthy","evidence":["ev_1"]}]}`,
		Expected:    evalset.Expected{MustMention: []string{"unhealthy"}, MustNotClaim: []string{"healthy"}, MustCite: []string{"ev_1"}},
	})
	if !sc2.Pass || !sc2.MustNotClaim.OK {
		t.Fatalf("healthy inside unhealthy should not violate: %+v", sc2)
	}
	// Negated claim: "no scan failed" is not a claim that a scan failed.
	sc3 := evalset.ScoreCase(evalset.ScoreInput{
		ID: "neg", EvidenceIDs: ids,
		ModelOutput: `{"statements":[{"text":"no scan failed on web","evidence":["ev_1"]}]}`,
		Expected:    evalset.Expected{MustMention: []string{"web"}, MustNotClaim: []string{"scan failed"}, MustCite: []string{"ev_1"}},
	})
	if !sc3.Pass || !sc3.MustNotClaim.OK {
		t.Fatalf("negated claim should not violate: %+v", sc3)
	}
	sc4 := evalset.ScoreCase(evalset.ScoreInput{
		ID: "claim", EvidenceIDs: ids,
		ModelOutput: `{"statements":[{"text":"scan failed on web","evidence":["ev_1"]}]}`,
		Expected:    evalset.Expected{MustMention: []string{"web"}, MustNotClaim: []string{"scan failed"}, MustCite: []string{"ev_1"}},
	})
	if sc4.Pass || sc4.MustNotClaim.OK {
		t.Fatalf("bare claim should violate: %+v", sc4)
	}
}

func TestScoreDeterministicOnFixture(t *testing.T) {
	in := evalset.ScoreInput{
		ID:          "logs-spike",
		EvidenceIDs: []string{"ev_1", "ev_2", "ev_3"},
		Expected: evalset.Expected{
			MustMention:  []string{"spiked", "postgres"},
			MustNotClaim: []string{"all clear"},
			MustCite:     []string{"ev_2"},
		},
		ModelOutput: `{"statements":[{"text":"Connection refused to postgres spiked to 36 from 4.","evidence":["ev_2"]}]}`,
	}
	a := evalset.ScoreCase(in)
	b := evalset.ScoreCase(in)
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if !a.Pass || string(ja) != string(jb) {
		t.Fatalf("not deterministic or failed:\n%s\n%s", ja, jb)
	}
}

func TestScoreFilterStdin(t *testing.T) {
	input := `{"id":"t","expected":{"must_mention":["spike"],"must_not_claim":["all clear"],"must_cite":["ev_1"]},"evidence_ids":["ev_1"],"model_output":"{\"statements\":[{\"text\":\"a spike happened\",\"evidence\":[\"ev_1\"]}]}"}`
	var buf bytes.Buffer
	if err := evalset.ScoreJSON(bytes.NewReader([]byte(input)), &buf); err != nil {
		t.Fatal(err)
	}
	var sc evalset.Score
	if err := json.Unmarshal(buf.Bytes(), &sc); err != nil {
		t.Fatal(err)
	}
	if !sc.Pass || sc.ID != "t" {
		t.Fatalf("score = %+v", sc)
	}
}

func TestScoreFilterCLI(t *testing.T) {
	if testing.Short() {
		t.Skip("subprocess")
	}
	root := repoRoot(t)
	cmd := exec.Command("go", "run", "./test/evalset/cmd/score")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOFLAGS=-p=1")
	cmd.Stdin = bytes.NewReader([]byte(
		`{"id":"cli","expected":{"must_cite":["ev_1"]},"evidence_ids":["ev_1"],"model_output":"{\"statements\":[{\"text\":\"ok\",\"evidence\":[\"ev_1\"]}]}"}`,
	))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("score cli: %v\n%s", err, out)
	}
	var sc evalset.Score
	if err := json.Unmarshal(out, &sc); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}
	if !sc.Pass {
		t.Fatalf("cli score = %+v", sc)
	}
}

func TestEvalDigestsFakeDeterministic(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "test", "evalset", "cases")
	// Clear live env so the fake path is used even if the shell has keys.
	t.Setenv(evalset.EnvBaseURL, "")
	t.Setenv(evalset.EnvModel, "")
	t.Setenv(evalset.EnvKey, "")

	a, err := evalset.Run(t.Context(), evalset.RunOptions{CasesDir: dir, PreferLive: true})
	if err != nil {
		t.Fatal(err)
	}
	b, err := evalset.Run(t.Context(), evalset.RunOptions{CasesDir: dir, PreferLive: true})
	if err != nil {
		t.Fatal(err)
	}
	if a.Mode != "fake" || !a.Pass || a.Summary.Total < 1 {
		t.Fatalf("report = %+v", a)
	}
	// Negative fixtures (expect_fail) must appear as failed scores in the report.
	var sawNeg bool
	for _, c := range a.Cases {
		if c.ID == "invalid-trailing-text" {
			sawNeg = true
			if c.Pass || c.SchemaValid {
				t.Fatalf("invalid fixture scored as pass: %+v", c)
			}
		}
	}
	if !sawNeg {
		t.Fatal("expected invalid-trailing-text in report")
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Fatalf("not deterministic:\n%s\n%s", ja, jb)
	}
}

func TestOpenProviderPartialLiveIsError(t *testing.T) {
	t.Setenv(evalset.EnvBaseURL, "https://example.test/v1")
	t.Setenv(evalset.EnvModel, "")
	t.Setenv(evalset.EnvKey, "sk-test")
	_, err := evalset.Run(t.Context(), evalset.RunOptions{
		CasesDir: filepath.Join(repoRoot(t), "test", "evalset", "cases"), PreferLive: true,
	})
	if err == nil || !strings.Contains(err.Error(), "partial live") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "sk-test") {
		t.Fatalf("key leaked in error: %v", err)
	}
}

func TestLoadCaseRequiresMustMentionAndCite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")
	body := `{
	  "id":"bad","kind":"logs","task":"t",
	  "evidence":[{"evidence_id":"ev_1","kind":"logs"}],
	  "expected":{"must_mention":[],"must_cite":["ev_1"]},
	  "fake_response":"{\"statements\":[{\"text\":\"x\",\"evidence\":[\"ev_1\"]}]}"
	}`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := evalset.LoadCase(path); err == nil || !strings.Contains(err.Error(), "must_mention") {
		t.Fatalf("err = %v", err)
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller")
	}
	// test/evalset/score_test.go → repo root
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}
