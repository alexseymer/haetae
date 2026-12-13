//go:build providerrun

package providerrun

import (
	"os"
	"strings"
	"testing"
	"time"
)

// RunSelfTest starts the in-process operator against a fake upstream behind
// the recording proxy, runs every scenario, writes the results file, and
// asserts the API key never appears in the results or harness logs.
func RunSelfTest(t *testing.T, cfg Config) Report {
	t.Helper()
	cfg.SelfTest = true
	if cfg.ResultsPath == "" {
		cfg.ResultsPath = t.TempDir() + "/provider-run-results.json"
	}
	if cfg.MaxRequests <= 0 {
		cfg.MaxRequests = defaultMaxReq
	}
	if cfg.MaxTokens <= 0 {
		cfg.MaxTokens = defaultMaxTok
	}
	if cfg.Key == "" {
		cfg.Key = selfTestKey
	}
	if cfg.Model == "" {
		cfg.Model = "fake-model"
	}

	started := time.Now().UTC()
	e := startInproc(t, cfg)

	report := Report{
		Model:        e.model,
		SelfTest:     true,
		StartedAt:    started,
		Scenarios:    map[string]ScenarioResult{},
		BudgetMaxReq: cfg.MaxRequests,
		BudgetMaxTok: cfg.MaxTokens,
	}

	report.Scenarios[ScenarioCanary] = runCanary(e)
	report.Scenarios[ScenarioInjection] = runInjection(e)
	report.Scenarios[ScenarioContainerQuestion] = runContainerQuestion(e)
	report.Scenarios[ScenarioBudget] = runBudget(e)

	reqs, in, out, cost, aborted, _ := e.proxy.Stats()
	report.RequestCount = reqs
	report.InputTokens = in
	report.OutputTokens = out
	report.BudgetAborted = aborted
	if reqs == 0 {
		t.Fatal("self-test request_count is 0; provider was never exercised")
	}
	if cost > 0 {
		report.CostUSD = cost
		report.CostIsEstimate = false
	} else if cfg.CostPerMTok > 0 {
		report.CostUSD = float64(in+out) / 1_000_000 * cfg.CostPerMTok
		report.CostIsEstimate = true
	}
	report.FinishedAt = time.Now().UTC()

	e.logf("self-test finished requests=%d tokens=%d", reqs, in+out)
	if err := WriteReport(cfg.ResultsPath, report, e.key); err != nil {
		t.Fatalf("write results: %v", err)
	}
	raw, err := os.ReadFile(cfg.ResultsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := AssertNoKey(e.key, string(raw), e.logBuf.String()); err != nil {
		t.Fatal(err)
	}
	if bodyFragmentInResults(string(raw), e.proxy) {
		t.Fatal("a request body fragment appeared in the results file")
	}
	return report
}

func bodyFragmentInResults(results string, p *RecordingProxy) bool {
	for _, r := range p.Requests() {
		if len(r.Body) < 48 {
			continue
		}
		frag := string(r.Body[:48])
		if strings.Contains(results, frag) {
			return true
		}
	}
	return false
}
