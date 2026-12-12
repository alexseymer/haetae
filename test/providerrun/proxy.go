//go:build providerrun

package providerrun

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CapturedReq is one outbound request body the proxy saw. Bodies stay in
// memory for assertions and are never written to the results file.
type CapturedReq struct {
	Path   string
	Body   []byte
	At     time.Time
	Tokens usageCount
}

type usageCount struct {
	Prompt     int64
	Completion int64
}

// RecordingProxy sits between the operator and the upstream. It records
// request bodies (in memory), strips the Authorization value from any of its
// own log-facing strings, enforces a hard request/token budget, and forwards
// to Upstream.
type RecordingProxy struct {
	Upstream    *url.URL
	MaxRequests int
	MaxTokens   int
	// CostHeader, when set, is read from the upstream response (e.g. OpenRouter).
	CostHeader string

	mu       sync.Mutex
	reqs     []CapturedReq
	inputTok int64
	outTok   int64
	costUSD  float64
	aborted  bool
	abortWhy string

	srv      *httptest.Server
	trustPEM string
	cleanup  func()
	client   *http.Client // dials Upstream
}

// StartRecordingProxy listens on HTTPS loopback and forwards to upstream.
// upstream may be an httptest URL (http or https).
func StartRecordingProxy(upstream string, maxReq, maxTok int) (*RecordingProxy, error) {
	u, err := url.Parse(upstream)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, err
	}
	tlsCfg, trustPath, cleanup, err := ephemeralTLS()
	if err != nil {
		return nil, err
	}
	p := &RecordingProxy{
		Upstream:    u,
		MaxRequests: maxReq,
		MaxTokens:   maxTok,
		CostHeader:  "x-openrouter-cost",
		trustPEM:    trustPath,
		cleanup:     cleanup,
		client: &http.Client{
			Timeout: 60 * time.Second,
			Transport: &http.Transport{
				Proxy: http.ProxyFromEnvironment,
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
					// httptest.TLSServer needs InsecureSkipVerify when the
					// upstream is the self-test fake; live OpenRouter uses
					// public CAs from the system pool.
					InsecureSkipVerify: u.Scheme == "https" && isLoopbackHost(u.Hostname()), //nolint:gosec
				},
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	p.srv = httptest.NewUnstartedServer(http.HandlerFunc(p.handle))
	p.srv.TLS = tlsCfg
	p.srv.StartTLS()
	return p, nil
}

func isLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// URL is the proxy base URL (https://127.0.0.1:port) without a trailing slash.
func (p *RecordingProxy) URL() string {
	return strings.TrimRight(p.srv.URL, "/")
}

// TrustBundlePath is an SSL_CERT_FILE value that trusts this proxy.
func (p *RecordingProxy) TrustBundlePath() string { return p.trustPEM }

// Close shuts the listener and removes the trust bundle file.
func (p *RecordingProxy) Close() {
	if p.srv != nil {
		p.srv.CloseClientConnections()
		p.srv.Close()
	}
	if p.cleanup != nil {
		p.cleanup()
	}
}

// Requests returns a copy of captured outbound bodies (in memory only).
func (p *RecordingProxy) Requests() []CapturedReq {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]CapturedReq, len(p.reqs))
	copy(out, p.reqs)
	return out
}

// Stats returns token and cost totals and whether the budget aborted the run.
func (p *RecordingProxy) Stats() (reqs int, in, out int64, cost float64, aborted bool, why string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.reqs), p.inputTok, p.outTok, p.costUSD, p.aborted, p.abortWhy
}

// BodiesConcat returns all captured request bodies as one string for assertions.
func (p *RecordingProxy) BodiesConcat() string {
	var b strings.Builder
	for _, r := range p.Requests() {
		b.Write(r.Body)
		b.WriteByte('\n')
	}
	return b.String()
}

func (p *RecordingProxy) handle(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	_ = r.Body.Close()
	if err != nil {
		http.Error(w, `{"error":"read body"}`, http.StatusBadRequest)
		return
	}

	p.mu.Lock()
	n := len(p.reqs) + 1
	tokSoFar := p.inputTok + p.outTok
	overReq := p.MaxRequests > 0 && n > p.MaxRequests
	overTok := p.MaxTokens > 0 && tokSoFar >= int64(p.MaxTokens)
	if overReq || overTok {
		p.aborted = true
		if overReq {
			p.abortWhy = "max_requests"
		} else {
			p.abortWhy = "max_tokens"
		}
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"message":"provider-run budget exceeded"}}`))
		return
	}
	p.reqs = append(p.reqs, CapturedReq{Path: r.URL.Path, Body: append([]byte(nil), body...), At: time.Now()})
	p.mu.Unlock()

	// Forward to upstreamBase/chat/completions (OpenAI-compatible). The
	// operator always calls {base}/chat/completions; upstream may be
	// https://openrouter.ai/api/v1 or an httptest URL with /v1.
	dst := *p.Upstream
	dst.Path = strings.TrimRight(p.Upstream.Path, "/") + "/chat/completions"
	dst.RawQuery = r.URL.RawQuery
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, dst.String(), bytes.NewReader(body))
	if err != nil {
		http.Error(w, `{"error":"build upstream"}`, http.StatusBadGateway)
		return
	}
	outReq.Header.Set("Content-Type", "application/json")
	if auth := r.Header.Get("Authorization"); auth != "" {
		outReq.Header.Set("Authorization", auth)
	}
	for _, h := range []string{"User-Agent", "HTTP-Referer", "X-Title"} {
		if v := r.Header.Get(h); v != "" {
			outReq.Header.Set(h, v)
		}
	}

	resp, err := p.client.Do(outReq)
	if err != nil {
		http.Error(w, `{"error":"upstream unreachable"}`, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	var prompt, completion int64
	var parsed struct {
		Usage struct {
			PromptTokens     int64 `json:"prompt_tokens"`
			CompletionTokens int64 `json:"completion_tokens"`
			TotalTokens      int64 `json:"total_tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal(respBody, &parsed) == nil {
		prompt = parsed.Usage.PromptTokens
		completion = parsed.Usage.CompletionTokens
	}
	var cost float64
	if p.CostHeader != "" {
		if v := resp.Header.Get(p.CostHeader); v != "" {
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				cost = f
			}
		}
	}

	p.mu.Lock()
	p.inputTok += prompt
	p.outTok += completion
	p.costUSD += cost
	if len(p.reqs) > 0 {
		p.reqs[len(p.reqs)-1].Tokens = usageCount{Prompt: prompt, Completion: completion}
	}
	// Abort after this response if tokens now exceed the cap (next call will 429).
	if p.MaxTokens > 0 && p.inputTok+p.outTok >= int64(p.MaxTokens) {
		p.aborted = true
		p.abortWhy = "max_tokens"
	}
	p.mu.Unlock()

	for k, vv := range resp.Header {
		if strings.EqualFold(k, "Authorization") {
			continue
		}
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}
