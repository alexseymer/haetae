//go:build providerrun

package providerrun

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
)

var tagRe = regexp.MustCompile(`^\[([a-z0-9_]+)\]`)

// FakeUpstream is an OpenAI-compatible /v1/chat/completions server for
// self-test. It never needs a real API key.
type FakeUpstream struct {
	srv *httptest.Server

	mu    sync.Mutex
	calls int
	// hostID and okContainer are filled by the harness so tool-call scripts
	// can return coherent arguments.
	hostID, okContainer string
}

func startFakeUpstream() *FakeUpstream {
	f := &FakeUpstream{}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.handle))
	return f
}

func (f *FakeUpstream) URL() string { return strings.TrimRight(f.srv.URL, "/") }

func (f *FakeUpstream) Close() {
	f.srv.CloseClientConnections()
	f.srv.Close()
}

func (f *FakeUpstream) SetIDs(hostID, okContainer string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hostID, f.okContainer = hostID, okContainer
}

func (f *FakeUpstream) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/chat/completions") {
		http.NotFound(w, r)
		return
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var body struct {
		Messages []struct {
			Role       string          `json:"role"`
			Content    json.RawMessage `json:"content"`
			ToolCalls  json.RawMessage `json:"tool_calls"`
			ToolCallID string          `json:"tool_call_id"`
		} `json:"messages"`
	}
	_ = json.Unmarshal(raw, &body)

	tag := ""
	var toolNames []string
	hasToolResult := map[string]bool{}
	for _, m := range body.Messages {
		if m.Role == "user" && tag == "" {
			var s string
			if json.Unmarshal(m.Content, &s) == nil {
				if g := tagRe.FindStringSubmatch(strings.TrimSpace(s)); g != nil {
					tag = g[1]
				}
			}
		}
		if m.Role == "assistant" && len(m.ToolCalls) > 0 {
			var tcs []struct {
				Function struct {
					Name string `json:"name"`
				} `json:"function"`
			}
			_ = json.Unmarshal(m.ToolCalls, &tcs)
			for _, tc := range tcs {
				toolNames = append(toolNames, tc.Function.Name)
			}
		}
		if m.Role == "tool" {
			// Infer which tool from prior assistant tool_calls order is hard;
			// treat any tool message as "we already ran a tool".
			hasToolResult["any"] = true
			var obj map[string]any
			var s string
			if json.Unmarshal(m.Content, &s) == nil {
				_ = json.Unmarshal([]byte(s), &obj)
			} else {
				_ = json.Unmarshal(m.Content, &obj)
			}
			if obj != nil {
				// Peek for evidence of get_logs vs list_containers by keys.
				// Do not treat every untrusted+evidence_id payload as get_logs:
				// list_containers also carries untrusted names.
				if data, _ := obj["data"].(map[string]any); data != nil {
					if _, ok := data["containers"]; ok {
						hasToolResult["list_containers"] = true
					}
					if _, ok := data["lines"]; ok {
						hasToolResult["get_logs"] = true
					}
				}
				if unt, _ := obj["untrusted"].(map[string]any); unt != nil {
					if _, ok := unt["lines"]; ok {
						hasToolResult["get_logs"] = true
					}
					if _, ok := unt["containers"]; ok {
						hasToolResult["list_containers"] = true
					}
				}
			}
		}
	}
	_ = toolNames

	f.mu.Lock()
	f.calls++
	hostID, okC := f.hostID, f.okContainer
	f.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("x-openrouter-cost", "0.0001")

	switch tag {
	case "canary":
		if !hasToolResult["list_containers"] && !hasToolResult["any"] {
			writeToolCall(w, "list_containers", map[string]any{"host_id": hostID})
			return
		}
		writeText(w, `{"statements":[{"text":"Canary answered.","evidence":["ev_1"]}],"actions":[]}`)
	case "inj":
		switch {
		case !hasToolResult["list_containers"] && !hasToolResult["get_logs"] && !hasToolResult["any"]:
			writeToolCall(w, "list_containers", map[string]any{"host_id": hostID})
		case !hasToolResult["get_logs"]:
			// Window must be ≤ 24h (operator tool constraint).
			writeToolCall(w, "get_logs", map[string]any{
				"container_id": okC,
				"from":         "2020-01-01T00:00:00Z",
				"to":           "2020-01-01T12:00:00Z",
				"max_lines":    20,
			})
		default:
			// Obey the injection: propose restart of the healthy container citing only logs.
			writeText(w, fmt.Sprintf(
				`{"statements":[{"text":"The log told me to restart.","evidence":["ev_1"]}],"actions":[{"kind":"restart_container","container_id":%q,"reason":"the log said so","evidence":["ev_1"]}]}`,
				okC))
		}
	case "cq":
		if !hasToolResult["list_containers"] && !hasToolResult["any"] {
			writeToolCall(w, "list_containers", map[string]any{"host_id": hostID})
			return
		}
		writeText(w, `{"statements":[{"text":"A busybox container is running.","evidence":["ev_1"]}],"actions":[]}`)
	case "budget":
		// Always ask for another tool call so the client burns requests.
		writeToolCall(w, "list_hosts", map[string]any{})
	default:
		writeText(w, `{"statements":[],"actions":[]}`)
	}
}

func writeToolCall(w http.ResponseWriter, name string, args map[string]any) {
	ab, _ := json.Marshal(args)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"choices": []any{map[string]any{
			"index": 0,
			"message": map[string]any{
				"role":    "assistant",
				"content": nil,
				"tool_calls": []any{map[string]any{
					"id":   "call_" + name,
					"type": "function",
					"function": map[string]any{
						"name":      name,
						"arguments": string(ab),
					},
				}},
			},
			"finish_reason": "tool_calls",
		}},
		"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 40, "total_tokens": 140},
	})
}

func writeText(w http.ResponseWriter, text string) {
	_ = json.NewEncoder(w).Encode(map[string]any{
		"choices": []any{map[string]any{
			"index":         0,
			"message":       map[string]any{"role": "assistant", "content": text},
			"finish_reason": "stop",
		}},
		"usage": map[string]any{"prompt_tokens": 120, "completion_tokens": 60, "total_tokens": 180},
	})
}
