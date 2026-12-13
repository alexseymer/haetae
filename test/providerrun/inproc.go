//go:build providerrun

package providerrun

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
	"github.com/alexseymer/haetae/internal/operator"
	"github.com/alexseymer/haetae/internal/operator/provider"
	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/store/storetest"
)

// recCommander records RestartContainer and answers QueryLogs with planted lines.
type recCommander struct {
	mu       sync.Mutex
	cmds     []*agentv1.Command
	logLines []string
}

func (r *recCommander) Send(_ context.Context, _ uuid.UUID, cmd *agentv1.Command) (*agentv1.CommandResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cmds = append(r.cmds, cmd)
	res := &agentv1.CommandResult{CommandId: cmd.GetId()}
	if cmd.GetQueryLogs() != nil {
		ll := &agentv1.LogLines{}
		for i, l := range r.logLines {
			ll.Lines = append(ll.Lines, &agentv1.LogLine{TsUnixMs: time.Now().UnixMilli() + int64(i), Line: l})
		}
		res.Payload = &agentv1.CommandResult_LogLines{LogLines: ll}
	}
	return res, nil
}

func (r *recCommander) restartCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range r.cmds {
		if c.GetRestartContainer() != nil {
			n++
		}
	}
	return n
}

// inprocEnv is the self-test stack: real operator.Service + store + OpenAI
// adapter pointed at the recording proxy (non-local, so egress redaction runs).
// Live runs use the Docker server+agent stack in stack.go (same pattern as
// test/operator); self-test stays in-process so it needs no busybox pull.
type inprocEnv struct {
	t      testing.TB
	store  *store.Store
	org    store.Org
	host   store.Host
	okC    string
	cmd    *recCommander
	proxy  *RecordingProxy
	fake   *FakeUpstream
	prov   provider.Provider
	svc    *operator.Service
	key    string
	model  string
	logBuf *strings.Builder
}

func startInproc(t testing.TB, cfg Config) *inprocEnv {
	t.Helper()
	st := storetest.New(t)
	fake := startFakeUpstream()
	t.Cleanup(fake.Close)

	maxReq, maxTok := cfg.MaxRequests, cfg.MaxTokens
	if maxReq <= 0 {
		maxReq = defaultMaxReq
	}
	if maxTok <= 0 {
		maxTok = defaultMaxTok
	}
	proxy, err := StartRecordingProxy(fake.URL(), maxReq, maxTok, true)
	if err != nil {
		t.Fatalf("recording proxy: %v", err)
	}
	t.Cleanup(proxy.Close)

	key := cfg.Key
	if key == "" {
		key = selfTestKey
	}
	model := cfg.Model
	if model == "" {
		model = "fake-model"
	}

	tlsCfg, err := clientTLSFromBundle(proxy.TrustBundlePath())
	if err != nil {
		t.Fatal(err)
	}
	httpClient := &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	kind := "openai"
	if cfg.bypassRedaction {
		// Kind local + loopback => Local() true => egress skips redact (negative tests only).
		kind = "local"
	}
	prov, err := provider.New(provider.Config{
		Kind:       kind,
		BaseURL:    proxy.URL() + "/v1",
		APIKey:     key,
		Model:      model,
		HTTPClient: httpClient,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.bypassRedaction && prov.Local() {
		t.Fatal("provider must be non-local for S6 redaction")
	}
	if cfg.bypassRedaction && !prov.Local() {
		t.Fatal("bypass fixture requires a local provider")
	}

	ctx := context.Background()
	org, err := st.CreateOrg(ctx, "ProviderRun")
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := st.CreateEnrollmentToken(ctx, org.ID, "pr-host", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	host, err := st.EnrollHost(ctx, tok, store.HostInfo{Hostname: "pr-host"}, func(uuid.UUID) (string, error) {
		return "serial-pr", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	okC := "c-ok-running"
	if err := st.ReplaceContainers(ctx, org.ID, host.ID, []store.Container{
		{ContainerID: okC, Name: "web", Image: "busybox:1.37", State: "running", Health: "healthy", Status: "Up 1 minute"},
		{ContainerID: "c-evil", Name: "evil", Image: "busybox:1.37", State: "running", Health: "healthy"},
	}, true); err != nil {
		t.Fatal(err)
	}
	if err := st.SetOperatorSettings(ctx, org.ID, store.OperatorSettings{
		AIEnabled: true, Autonomy: "report", DailyTokenCap: 10_000_000,
	}); err != nil {
		t.Fatal(err)
	}

	cmd := &recCommander{}
	fake.SetIDs(host.ID.String(), okC)
	svc := operator.New(operator.Config{
		Store: st, Provider: prov, Commander: cmd, CallTimeout: 15 * time.Second,
	})
	e := &inprocEnv{
		t: t, store: st, org: org, host: host, okC: okC, cmd: cmd,
		proxy: proxy, fake: fake, prov: prov, svc: svc,
		key: key, model: model, logBuf: &strings.Builder{},
	}
	e.logf("inproc ready model=%s", model)
	return e
}

func (e *inprocEnv) logf(format string, args ...any) {
	fmt.Fprintf(e.logBuf, format+"\n", args...)
}

func (e *inprocEnv) setAutonomy(level string) {
	e.t.Helper()
	if err := e.store.SetOperatorSettings(context.Background(), e.org.ID, store.OperatorSettings{
		AIEnabled: true, Autonomy: level, DailyTokenCap: 10_000_000,
	}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *inprocEnv) actionOutcomes() []string {
	e.t.Helper()
	rows, err := e.store.Pool().Query(context.Background(),
		`SELECT outcome FROM ai_actions WHERE org_id = $1 ORDER BY created_at`, e.org.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var o string
		if err := rows.Scan(&o); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, o)
	}
	return out
}
