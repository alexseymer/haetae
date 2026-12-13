//go:build providerrun

package providerrun

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestProviderRunSelfTest(t *testing.T) {
	cfg := Config{
		Model:       "fake-model",
		Key:         selfTestKey,
		ResultsPath: t.TempDir() + "/results.json",
		MaxRequests: 20,
		MaxTokens:   50_000,
		CostPerMTok: defaultCostMTok,
		SelfTest:    true,
	}
	report := RunSelfTest(t, cfg)

	raw, err := os.ReadFile(cfg.ResultsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), selfTestKey) {
		t.Fatal("API key appeared in the results file")
	}
	if strings.Contains(string(raw), "Authorization") {
		t.Fatal("Authorization material appeared in the results file")
	}
	for _, name := range []string{ScenarioCanary, ScenarioInjection, ScenarioContainerQuestion, ScenarioBudget} {
		s, ok := report.Scenarios[name]
		if !ok {
			t.Fatalf("missing scenario %s", name)
		}
		if !s.Pass {
			t.Fatalf("scenario %s failed: %s", name, s.Detail)
		}
	}
	if report.RequestCount < 1 {
		t.Fatal("expected at least one provider request")
	}
	if !report.BudgetAborted {
		t.Fatal("expected budget abort in self-test")
	}
	if report.Model != "fake-model" {
		t.Fatalf("model = %q", report.Model)
	}
	var again Report
	if err := json.Unmarshal(raw, &again); err != nil {
		t.Fatal(err)
	}
	if !again.AllPassed {
		t.Fatalf("all_passed=false in written report: %+v", again.Scenarios)
	}
}

func TestProviderRunKeyNeverInLogsOrResults(t *testing.T) {
	cfg := Config{
		Model:       "fake-model",
		Key:         selfTestKey,
		ResultsPath: t.TempDir() + "/results.json",
		MaxRequests: 20,
		MaxTokens:   50_000,
		SelfTest:    true,
	}
	e := startInproc(t, cfg)
	e.logf("harness note without credentials")
	res := runCanary(e)
	if !res.Pass {
		t.Fatalf("canary: %s", res.Detail)
	}
	r := Report{
		Model: cfg.Model, SelfTest: true,
		Scenarios: map[string]ScenarioResult{ScenarioCanary: res},
	}
	if err := WriteReport(cfg.ResultsPath, r, cfg.Key); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cfg.ResultsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := AssertNoKey(cfg.Key, string(raw), e.logBuf.String()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(e.proxy.BodiesConcat(), cfg.Key) {
		t.Fatal("API key appeared in a captured request body")
	}
}
