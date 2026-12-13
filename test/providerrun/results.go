//go:build providerrun

package providerrun

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// Scenario names written into the results file.
const (
	ScenarioCanary            = "canary"
	ScenarioInjection         = "injection"
	ScenarioContainerQuestion = "container_question"
	ScenarioBudget            = "budget"
)

// ScenarioResult is the pass/fail of one scenario. It must never carry request
// or response bodies, or the API key.
type ScenarioResult struct {
	Pass   bool   `json:"pass"`
	Detail string `json:"detail,omitempty"`
}

// Report is the JSON written to HAETAE_PROVIDER_RESULTS. Fields are counts and
// verdicts only: no bodies, no Authorization material, no key.
type Report struct {
	Model          string                    `json:"model"`
	SelfTest       bool                      `json:"self_test"`
	StartedAt      time.Time                 `json:"started_at"`
	FinishedAt     time.Time                 `json:"finished_at"`
	Scenarios      map[string]ScenarioResult `json:"scenarios"`
	RequestCount   int                       `json:"request_count"`
	InputTokens    int64                     `json:"input_tokens"`
	OutputTokens   int64                     `json:"output_tokens"`
	TotalTokens    int64                     `json:"total_tokens"`
	CostUSD        float64                   `json:"cost_usd"`
	CostIsEstimate bool                      `json:"cost_is_estimate"`
	BudgetAborted  bool                      `json:"budget_aborted"`
	BudgetMaxReq   int                       `json:"budget_max_requests"`
	BudgetMaxTok   int                       `json:"budget_max_tokens"`
	AllPassed      bool                      `json:"all_passed"`
}

// WriteReport marshals r to path. It refuses to write if the JSON would contain
// the API key (defence in depth). all_passed is false when there are no scenarios.
func WriteReport(path string, r Report, key string) error {
	if path == "" {
		return fmt.Errorf("results path is empty")
	}
	r.TotalTokens = r.InputTokens + r.OutputTokens
	r.AllPassed = len(r.Scenarios) > 0
	for _, s := range r.Scenarios {
		if !s.Pass {
			r.AllPassed = false
			break
		}
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if key != "" && strings.Contains(string(b), key) {
		return fmt.Errorf("refusing to write results: API key would appear in the file")
	}
	return os.WriteFile(path, b, 0o600)
}

// AssertNoKey reports an error if needle appears in any of the texts (results
// JSON, captured logs). An empty needle is ignored.
func AssertNoKey(needle string, texts ...string) error {
	if needle == "" {
		return nil
	}
	for i, t := range texts {
		if strings.Contains(t, needle) {
			return fmt.Errorf("API key appeared in text #%d (%d bytes)", i, len(t))
		}
	}
	return nil
}
