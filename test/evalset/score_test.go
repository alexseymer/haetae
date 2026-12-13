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

func TestScoreDeterministicOnFixture(t *testing.T) {
	in := evalset.ScoreInput{
		ID:          "logs-spike",
		EvidenceIDs: []string{"ev_1", "ev_2", "ev_3"},
		Expected: evalset.Expected{
			MustMention:  []string{"spike", "postgres"},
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
	input := `{"id":"t","expected":{"must_mention":["spike"],"must_not_claim":["all clear"],"must_cite":["ev_1"]},"evidence_ids":["ev_1"],"model_output":"{\"statements\":[{\"text\":\"a spike\",\"evidence\":[\"ev_1\"]}]}"}`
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
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Fatalf("not deterministic:\n%s\n%s", ja, jb)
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
