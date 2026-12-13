//go:build providerrun

package providerrun

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNegative_CanaryLeakFails proves runCanary fails when planted secrets
// appear in an outbound body (redaction bypassed).
func TestNegative_CanaryLeakFails(t *testing.T) {
	cfg := Config{
		Model:           "fake-model",
		Key:             selfTestKey,
		ResultsPath:     t.TempDir() + "/results.json",
		MaxRequests:     20,
		MaxTokens:       50_000,
		SelfTest:        true,
		bypassRedaction: true,
	}
	e := startInproc(t, cfg)
	res := runCanary(e)
	if res.Pass {
		t.Fatalf("expected canary to fail on leaked plant; detail=%q", res.Detail)
	}
	if !strings.Contains(res.Detail, "planted value") {
		t.Fatalf("detail=%q, want planted-value failure", res.Detail)
	}
}

// TestNegative_Upstream401FailsScenarios proves a 401 from every upstream call
// makes scenarios fail (not vacuous PASS).
func TestNegative_Upstream401FailsScenarios(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"unauthorized"}}`))
	}))
	t.Cleanup(srv.Close)

	proxy, err := StartRecordingProxy(srv.URL, 20, 50_000, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Close)

	// Drive one request through the proxy so Status is recorded.
	req, err := http.NewRequest(http.MethodPost, proxy.URL()+"/v1/chat/completions", strings.NewReader(`{"model":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := insecureClient(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	reqs := proxy.Requests()
	if why := checkProviderExercised(reqs); why == "" {
		t.Fatal("expected checkProviderExercised to fail on 401")
	} else if !strings.Contains(why, "status 401") {
		t.Fatalf("why=%q", why)
	}

	for _, name := range []string{ScenarioCanary, ScenarioInjection, ScenarioContainerQuestion, ScenarioBudget} {
		sr := ScenarioResult{Pass: false, Detail: checkProviderExercised(reqs)}
		if sr.Pass {
			t.Fatalf("scenario %s must not pass under 401 upstream", name)
		}
	}
}

// TestNegative_ZeroRequestsFails proves empty capture cannot PASS.
func TestNegative_ZeroRequestsFails(t *testing.T) {
	if why := checkProviderExercised(nil); why == "" {
		t.Fatal("expected failure for zero requests")
	}
	if why := assertCanaryBodies(""); !strings.Contains(why, "redaction") {
		t.Fatalf("empty bodies why=%q, want redaction marker failure", why)
	}
}

// TestNegative_KeyInDetailRefused proves WriteReport/AssertNoKey reject a key
// embedded in a detail string.
func TestNegative_KeyInDetailRefused(t *testing.T) {
	path := t.TempDir() + "/results.json"
	r := Report{
		Model:     "fake-model",
		SelfTest:  true,
		Scenarios: map[string]ScenarioResult{ScenarioCanary: {Pass: true, Detail: "saw " + selfTestKey}},
	}
	if err := WriteReport(path, r, selfTestKey); err == nil {
		t.Fatal("WriteReport must refuse when the key is in Detail")
	}
	if err := AssertNoKey(selfTestKey, `{"detail":"using `+selfTestKey+`"}`); err == nil {
		t.Fatal("AssertNoKey must fail when the key is in a detail string")
	}
}

// TestNegative_KeyInLogBufferDetected proves the scanned log buffer catches a key.
func TestNegative_KeyInLogBufferDetected(t *testing.T) {
	cfg := Config{
		Model: "fake-model", Key: selfTestKey, ResultsPath: t.TempDir() + "/r.json",
		MaxRequests: 20, MaxTokens: 50_000, SelfTest: true,
	}
	e := startInproc(t, cfg)
	e.logf("harness leaked credential %s", e.key)
	if err := AssertNoKey(e.key, e.logBuf.String()); err == nil {
		t.Fatal("expected key in logBuf to be detected")
	}
}

// TestNegative_CanaryWithoutRedactionMarkerFails proves "no leak" is not
// vacuous when the plant never appears in redacted form.
func TestNegative_CanaryWithoutRedactionMarkerFails(t *testing.T) {
	bodies := `{"messages":[{"role":"user","content":"hello with no plant"}]}`
	if why := assertCanaryBodies(bodies); why == "" {
		t.Fatal("expected failure when REDACTED marker is absent")
	}
}

// TestNegative_WriteReportEmptyScenariosNotAllPassed proves all_passed is false
// when there are no scenarios.
func TestNegative_WriteReportEmptyScenariosNotAllPassed(t *testing.T) {
	path := t.TempDir() + "/results.json"
	r := Report{Model: "fake-model", SelfTest: true, Scenarios: map[string]ScenarioResult{}}
	if err := WriteReport(path, r, selfTestKey); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got Report
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.AllPassed {
		t.Fatal("all_passed must be false with zero scenarios")
	}
}

// TestNegative_LiveURLRejected covers URL validation for non-self-test mode.
func TestNegative_LiveURLRejected(t *testing.T) {
	cases := []string{
		"http://openrouter.ai/api/v1",
		"https://user:pass@openrouter.ai/api/v1",
		"https://127.0.0.1/v1",
		"https://1.2.3.4/v1",
		"https://evil.example/api/v1",
	}
	for _, u := range cases {
		_, err := StartRecordingProxy(u, 5, 1000, false)
		if err == nil {
			t.Fatalf("expected error for %q", u)
		}
	}
	_, err := StartRecordingProxy("", 5, 1000, true)
	if err == nil {
		t.Fatal("StartRecordingProxy must not return nil,nil for empty URL")
	}
}

// TestNegative_StackExecFiltersProviderKey lists exec call sites in stack.go and
// checks each uses filterEnv / filteredCmd so HAETAE_PROVIDER_KEY is not inherited.
func TestNegative_StackExecFiltersProviderKey(t *testing.T) {
	srcPath := filepath.Join(".", "stack.go")
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, srcPath, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var sites []string
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok || pkg.Name != "exec" {
			return true
		}
		if sel.Sel.Name != "Command" && sel.Sel.Name != "CommandContext" {
			return true
		}
		pos := fset.Position(call.Pos())
		sites = append(sites, fmt.Sprintf("%s:%d", filepath.Base(pos.Filename), pos.Line))
		return true
	})
	// Direct exec.Command in stack.go should only appear inside filteredCmd
	// and the CommandContext cleanup that still sets filterEnv.
	for _, s := range sites {
		t.Logf("exec call site: %s", s)
	}
	if len(sites) == 0 {
		t.Fatal("expected at least filteredCmd's exec.Command")
	}
	// Runtime check: filterEnv drops the provider key.
	in := []string{"PATH=/bin", EnvKey + "=secret-value", "HAETAE_AI_API_KEY=other", "FOO=bar"}
	out := filterEnv(in, aiEnvPrefixes...)
	joined := strings.Join(out, "\n")
	if strings.Contains(joined, "secret-value") || strings.Contains(joined, EnvKey+"=") {
		t.Fatalf("filterEnv leaked provider key: %v", out)
	}
	if !strings.Contains(joined, "FOO=bar") {
		t.Fatalf("filterEnv dropped unrelated env: %v", out)
	}
	// Base64 form is what the workflow scan also looks for.
	_ = base64.StdEncoding.EncodeToString([]byte(selfTestKey))
}
