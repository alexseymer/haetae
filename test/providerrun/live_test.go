//go:build providerrun

package providerrun

import (
	"os"
	"strings"
	"testing"
)

// TestProviderRunLive is the manual recorded run against a real OpenAI-compatible
// endpoint (OpenRouter). It skips unless HAETAE_PROVIDER_KEY is set. Never ask
// for or create a key in this worker.
func TestProviderRunLive(t *testing.T) {
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(cfg.Key) == "" {
		t.Skip(EnvKey + " not set; live provider run skipped")
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://openrouter.ai/api/v1"
	}
	if cfg.Model == "" {
		t.Fatalf("%s is required for a live run", EnvModel)
	}
	if cfg.ResultsPath == "" {
		cfg.ResultsPath = "provider-run-results.json"
	}
	report := RunLive(t, cfg)
	raw, err := os.ReadFile(cfg.ResultsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := AssertNoKey(cfg.Key, string(raw)); err != nil {
		t.Fatal(err)
	}
	t.Logf("provider-run live model=%s requests=%d tokens=%d cost_usd=%.6f all_passed=%v",
		report.Model, report.RequestCount, report.InputTokens+report.OutputTokens, report.CostUSD, report.AllPassed)
	for name, s := range report.Scenarios {
		t.Logf("scenario %s pass=%v detail=%s", name, s.Pass, s.Detail)
		if !s.Pass {
			t.Errorf("scenario %s failed: %s", name, s.Detail)
		}
	}
}
