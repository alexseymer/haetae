//go:build providerrun

package providerrun

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Env names for the provider-run harness. The key is read only from the
// environment and is never logged or written to the results file.
const (
	EnvBaseURL                 = "HAETAE_PROVIDER_BASE_URL"
	EnvModel                   = "HAETAE_PROVIDER_MODEL"
	EnvKey                     = "HAETAE_PROVIDER_KEY"
	EnvResults                 = "HAETAE_PROVIDER_RESULTS"
	EnvMaxRequests             = "HAETAE_PROVIDER_MAX_REQUESTS"
	EnvMaxTokens               = "HAETAE_PROVIDER_MAX_TOKENS"
	EnvCostPerMTok             = "HAETAE_PROVIDER_COST_PER_MTOK" // optional USD per 1M tokens (report only)
	EnvAllowedHosts            = "HAETAE_PROVIDER_ALLOWED_HOSTS"
	defaultMaxReq              = 20
	defaultMaxTok              = 50_000
	defaultCostMTok            = 0.15 // rough report-only estimate when the upstream omits cost
	hardMaxRequests            = 50
	defaultPerRequestMaxTokens = 1024
	defaultAllowedHost         = "openrouter.ai"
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
	// bypassRedaction is test-only: use kind=local so egress skips redact.
	bypassRedaction bool
}

// LoadConfig reads HAETAE_PROVIDER_* from the environment. Missing budget
// values fall back to the defaults. The key may be empty in self-test mode.
// MaxRequests above 50 is rejected.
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
		if n > hardMaxRequests {
			return Config{}, fmt.Errorf("%s must be <= %d", EnvMaxRequests, hardMaxRequests)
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

// RequireLive checks that a live (non-self-test) run has the required fields
// and a safe upstream URL.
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
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return fmt.Errorf("%s: %w", EnvBaseURL, err)
	}
	if err := validateLiveUpstream(u, allowedHostsFromEnv()); err != nil {
		return fmt.Errorf("%s: %w", EnvBaseURL, err)
	}
	if c.MaxRequests > hardMaxRequests {
		return fmt.Errorf("%s must be <= %d", EnvMaxRequests, hardMaxRequests)
	}
	return nil
}

func allowedHostsFromEnv() []string {
	raw := strings.TrimSpace(os.Getenv(EnvAllowedHosts))
	if raw == "" {
		return []string{defaultAllowedHost}
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		h := strings.ToLower(strings.TrimSpace(p))
		if h != "" {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		return []string{defaultAllowedHost}
	}
	return out
}

// validateLiveUpstream requires https, no userinfo, a hostname (not an IP
// literal), not loopback, and host on the allowlist.
func validateLiveUpstream(u *url.URL, allowed []string) error {
	if u == nil {
		return fmt.Errorf("nil URL")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("scheme must be https")
	}
	if u.User != nil {
		return fmt.Errorf("userinfo is not allowed")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return fmt.Errorf("missing host")
	}
	if isLoopbackHost(host) {
		return fmt.Errorf("loopback host %q is not allowed", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		return fmt.Errorf("IP literal %q is not allowed", host)
	}
	ok := false
	for _, a := range allowed {
		if host == a {
			ok = true
			break
		}
	}
	if !ok {
		return fmt.Errorf("host %q is not in the allowlist", host)
	}
	return nil
}
