//go:build providerrun

package providerrun

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Env names for the provider-run harness. The key is read only from the
// environment and is never logged or written to the results file.
const (
	EnvBaseURL      = "HAETAE_PROVIDER_BASE_URL"
	EnvModel        = "HAETAE_PROVIDER_MODEL"
	EnvKey          = "HAETAE_PROVIDER_KEY"
	EnvResults      = "HAETAE_PROVIDER_RESULTS"
	EnvMaxRequests  = "HAETAE_PROVIDER_MAX_REQUESTS"
	EnvMaxTokens    = "HAETAE_PROVIDER_MAX_TOKENS"
	EnvCostPerMTok  = "HAETAE_PROVIDER_COST_PER_MTOK" // optional USD per 1M tokens (report only)
	defaultMaxReq   = 20
	defaultMaxTok   = 50_000
	defaultCostMTok = 0.15 // rough report-only estimate when the upstream omits cost
)

// Config is the harness input. For the live run BaseURL/Model/Key come from
// the environment; self-test fills them for a local fake upstream.
type Config struct {
	BaseURL     string // real upstream (OpenRouter); empty in self-test until the fake is up
	Model       string
	Key         string
	ResultsPath string
	MaxRequests int
	MaxTokens   int
	CostPerMTok float64
	SelfTest    bool
}

// LoadConfig reads HAETAE_PROVIDER_* from the environment. Missing budget
// values fall back to the defaults. The key may be empty in self-test mode.
func LoadConfig() (Config, error) {
	c := Config{
		BaseURL:     strings.TrimSpace(os.Getenv(EnvBaseURL)),
		Model:       strings.TrimSpace(os.Getenv(EnvModel)),
		Key:         os.Getenv(EnvKey), // do not TrimSpace: keys can be padded by some vaults; still never log
		ResultsPath: strings.TrimSpace(os.Getenv(EnvResults)),
		MaxRequests: defaultMaxReq,
		MaxTokens:   defaultMaxTok,
		CostPerMTok: defaultCostMTok,
	}
	if v := strings.TrimSpace(os.Getenv(EnvMaxRequests)); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return Config{}, fmt.Errorf("%s must be a positive integer", EnvMaxRequests)
		}
		c.MaxRequests = n
	}
	if v := strings.TrimSpace(os.Getenv(EnvMaxTokens)); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return Config{}, fmt.Errorf("%s must be a positive integer", EnvMaxTokens)
		}
		c.MaxTokens = n
	}
	if v := strings.TrimSpace(os.Getenv(EnvCostPerMTok)); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f < 0 {
			return Config{}, fmt.Errorf("%s must be a non-negative number", EnvCostPerMTok)
		}
		c.CostPerMTok = f
	}
	return c, nil
}

// RequireLive checks that a live (non-self-test) run has the required fields.
func (c Config) RequireLive() error {
	if strings.TrimSpace(c.Key) == "" {
		return fmt.Errorf("%s is required for a live provider run", EnvKey)
	}
	if c.BaseURL == "" {
		return fmt.Errorf("%s is required for a live provider run", EnvBaseURL)
	}
	if c.Model == "" {
		return fmt.Errorf("%s is required for a live provider run", EnvModel)
	}
	if c.ResultsPath == "" {
		return fmt.Errorf("%s is required for a live provider run", EnvResults)
	}
	return nil
}
