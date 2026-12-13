package evalset

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/alexseymer/haetae/internal/operator"
	"github.com/alexseymer/haetae/internal/operator/provider"
)

// digestFormat attaches the same schema the operator sends on Digest calls.
func digestFormat() *provider.ResponseFormat {
	return &provider.ResponseFormat{
		Name:   "digest",
		Schema: operator.DigestJSONSchema,
		Strict: true,
	}
}

// Env names shared with the H9 provider-run harness. The key is never logged.
const (
	EnvBaseURL = "HAETAE_PROVIDER_BASE_URL"
	EnvModel   = "HAETAE_PROVIDER_MODEL"
	EnvKey     = "HAETAE_PROVIDER_KEY"
)

// RunReport is the JSON summary of one eval-digests run.
type RunReport struct {
	Mode    string     `json:"mode"` // fake | live
	Model   string     `json:"model,omitempty"`
	Pass    bool       `json:"pass"`
	Cases   []Score    `json:"cases"`
	Summary RunSummary `json:"summary"`
}

// RunSummary counts pass/fail.
type RunSummary struct {
	Total  int `json:"total"`
	Passed int `json:"passed"`
	Failed int `json:"failed"`
}

// RunOptions selects the provider and case directory.
type RunOptions struct {
	CasesDir string
	// Live uses HAETAE_PROVIDER_* when BaseURL/Model/Key are set in the env.
	// When false, or when the env is incomplete, the fake provider is used.
	PreferLive bool
}

// Run loads cases, calls the provider (fake or live), scores each reply, and
// returns a deterministic report for the fake path.
func Run(ctx context.Context, opt RunOptions) (RunReport, error) {
	cases, err := LoadCases(opt.CasesDir)
	if err != nil {
		return RunReport{}, err
	}
	p, mode, model, err := openProvider(opt.PreferLive)
	if err != nil {
		return RunReport{}, err
	}
	rep := RunReport{Mode: mode, Model: model, Cases: make([]Score, 0, len(cases))}
	for _, c := range cases {
		sc, err := runOne(ctx, p, mode, c)
		if err != nil {
			return RunReport{}, fmt.Errorf("case %s: %w", c.ID, err)
		}
		rep.Cases = append(rep.Cases, sc)
		// expect_fail cases are negative fixtures: a failed score is success.
		ok := sc.Pass
		if c.ExpectFail {
			ok = !sc.Pass
		}
		if ok {
			rep.Summary.Passed++
		} else {
			rep.Summary.Failed++
		}
	}
	rep.Summary.Total = len(rep.Cases)
	rep.Pass = rep.Summary.Failed == 0
	return rep, nil
}

func openProvider(preferLive bool) (provider.Provider, string, string, error) {
	base := strings.TrimSpace(os.Getenv(EnvBaseURL))
	model := strings.TrimSpace(os.Getenv(EnvModel))
	key := os.Getenv(EnvKey) // never log or put in errors
	hasBase := base != ""
	hasModel := model != ""
	hasKey := strings.TrimSpace(key) != ""
	any := hasBase || hasModel || hasKey
	all := hasBase && hasModel && hasKey

	if preferLive && any && !all {
		var missing []string
		if !hasBase {
			missing = append(missing, EnvBaseURL)
		}
		if !hasModel {
			missing = append(missing, EnvModel)
		}
		if !hasKey {
			missing = append(missing, EnvKey)
		}
		return nil, "", "", fmt.Errorf("evalset: partial live provider config (missing %s); refusing silent fake fallback", strings.Join(missing, ", "))
	}
	if preferLive && all {
		// Factory rejects plain http when a key is set (non-local kind).
		p, err := provider.NewOpenAICompat(provider.Config{
			Kind: "openai", BaseURL: base, Model: model, APIKey: key,
			Timeout: 60 * time.Second,
		})
		if err != nil {
			return nil, "", "", fmt.Errorf("evalset: live provider: %w (base URL must be https when a key is set)", err)
		}
		return p, "live", model, nil
	}
	return &provider.Fake{IsLocal: true, ModelID: "fake-digest"}, "fake", "fake-digest", nil
}

func runOne(ctx context.Context, p provider.Provider, mode string, c Case) (Score, error) {
	user, err := c.UserPayload()
	if err != nil {
		return Score{}, err
	}
	sys := c.System
	if sys == "" {
		sys = defaultSystem(c.Kind)
	}
	req := provider.Request{
		System: sys,
		Messages: []provider.Message{
			{Role: provider.RoleUser, Text: user},
		},
		MaxTokens:      1024,
		ResponseFormat: digestFormat(),
	}

	var modelText string
	if mode == "fake" {
		// Scripted reply from the fixture; still go through Fake so the
		// request (including response_format) is recorded.
		f, ok := p.(*provider.Fake)
		if !ok {
			return Score{}, fmt.Errorf("fake mode requires provider.Fake")
		}
		nBefore := len(f.Requests())
		f.Script = func(_ int, _ provider.Request) (provider.Response, error) {
			return provider.Response{Text: c.FakeResponse}, nil
		}
		resp, err := f.Complete(ctx, req)
		if err != nil {
			return Score{}, err
		}
		modelText = resp.Text
		reqs := f.Requests()
		if len(reqs) <= nBefore || reqs[len(reqs)-1].ResponseFormat == nil {
			return Score{}, fmt.Errorf("fake provider missing response_format on request")
		}
	} else {
		resp, err := p.Complete(ctx, req)
		if err != nil {
			// Live provider errors: score as a failed, schema-invalid case
			// without leaking provider detail that might hold secrets.
			return ScoreCase(ScoreInput{
				ID: c.ID, Expected: c.Expected, EvidenceIDs: c.EvidenceIDs(),
				RejectReason: "provider call failed",
			}), nil
		}
		modelText = resp.Text
	}

	return ScoreCase(ScoreInput{
		ID:          c.ID,
		Expected:    c.Expected,
		EvidenceIDs: c.EvidenceIDs(),
		ModelOutput: modelText,
	}), nil
}

func defaultSystem(kind string) string {
	switch kind {
	case "security":
		return `You write the security digest of Haetae. Reply with only {"statements":[{"text":"...","evidence":["ev_1"]}]}. Every statement must cite evidence ids. Never invent evidence ids.`
	default:
		return `You write the log summary of Haetae. Reply with only {"statements":[{"text":"...","evidence":["ev_1"]}]}. Every statement must cite evidence ids. Never invent evidence ids.`
	}
}
