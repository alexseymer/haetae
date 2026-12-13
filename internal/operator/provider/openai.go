package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
)

type openAI struct {
	name, base, key, model string
	local                  bool
	client                 *http.Client
	// skipResponseFormat is set after a 400 that rejects response_format /
	// json_schema, so later calls omit it. Strict validation still applies.
	skipResponseFormat atomic.Bool
}

// NewOpenAICompat returns a backend for OpenAI-style chat completions. With
// cfg.Kind "local" the key is optional and Local() depends on the host.
func NewOpenAICompat(cfg Config) (Provider, error) {
	if cfg.Kind != "local" {
		cfg.Kind = "openai"
	}
	base, local, err := resolveBase(cfg, "https://api.openai.com/v1")
	if err != nil {
		return nil, err
	}
	return &openAI{name: cfg.Kind, base: base, key: cfg.APIKey, model: cfg.Model,
		local: cfg.Kind == "local" && local, client: newClient(cfg)}, nil
}

func (o *openAI) Name() string { return o.name }
func (o *openAI) Local() bool  { return o.local }

// Model returns the configured model id.
func (o *openAI) Model() string { return o.model }

type oaFunc struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
	Arguments   *string         `json:"arguments,omitempty"`
}

type oaToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function oaFunc `json:"function"`
}

type oaMessage struct {
	Role       string       `json:"role"`
	Content    *string      `json:"content"`
	ToolCalls  []oaToolCall `json:"tool_calls,omitempty"`
	ToolCallID string       `json:"tool_call_id,omitempty"`
}

type oaTool struct {
	Type     string `json:"type"`
	Function oaFunc `json:"function"`
}

type oaJSONSchema struct {
	Name   string          `json:"name"`
	Schema json.RawMessage `json:"schema"`
	Strict bool            `json:"strict,omitempty"`
}

type oaResponseFormat struct {
	Type       string       `json:"type"`
	JSONSchema oaJSONSchema `json:"json_schema"`
}

type oaRequest struct {
	Model          string            `json:"model"`
	Messages       []oaMessage       `json:"messages"`
	Tools          []oaTool          `json:"tools,omitempty"`
	MaxTokens      int               `json:"max_tokens"`
	ResponseFormat *oaResponseFormat `json:"response_format,omitempty"`
}

type oaResponse struct {
	// Some gateways (OpenRouter) answer HTTP 200 with an error object.
	Error   json.RawMessage `json:"error"`
	Choices []struct {
		Message oaMessage `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int64 `json:"prompt_tokens"`
		CompletionTokens int64 `json:"completion_tokens"`
	} `json:"usage"`
}

func strp(s string) *string { return &s }

func (o *openAI) Complete(ctx context.Context, req Request) (Response, error) {
	body := oaRequest{Model: o.model, MaxTokens: clampMaxTokens(req.MaxTokens), Messages: []oaMessage{}}
	if req.System != "" {
		body.Messages = append(body.Messages, oaMessage{Role: "system", Content: strp(req.System)})
	}
	for _, m := range req.Messages {
		switch m.Role {
		case RoleUser:
			body.Messages = append(body.Messages, oaMessage{Role: "user", Content: strp(m.Text)})
		case RoleAssistant:
			msg := oaMessage{Role: "assistant"}
			if m.Text != "" || len(m.ToolCalls) == 0 {
				msg.Content = strp(m.Text)
			}
			for _, tc := range m.ToolCalls {
				args := string(rawOrEmptyObject(tc.Args))
				msg.ToolCalls = append(msg.ToolCalls, oaToolCall{ID: tc.ID, Type: "function",
					Function: oaFunc{Name: tc.Name, Arguments: &args}})
			}
			body.Messages = append(body.Messages, msg)
		case RoleTool:
			body.Messages = append(body.Messages, oaMessage{Role: "tool", ToolCallID: m.ToolCallID, Content: strp(m.Text)})
		default:
			return Response{}, fmt.Errorf("%w: unknown message role %q", ErrBadResponse, m.Role)
		}
	}
	for _, t := range req.Tools {
		body.Tools = append(body.Tools, oaTool{Type: "function",
			Function: oaFunc{Name: t.Name, Description: t.Description, Parameters: schemaOrObject(t.Schema)}})
	}
	wantFormat := req.ResponseFormat != nil && len(req.ResponseFormat.Schema) > 0
	useFormat := wantFormat && !o.skipResponseFormat.Load()
	if useFormat {
		name := req.ResponseFormat.Name
		if name == "" {
			name = "response"
		}
		body.ResponseFormat = &oaResponseFormat{
			Type: "json_schema",
			JSONSchema: oaJSONSchema{
				Name:   name,
				Schema: req.ResponseFormat.Schema,
				Strict: req.ResponseFormat.Strict,
			},
		}
	}

	headers := map[string]string{}
	if o.key != "" {
		headers["Authorization"] = "Bearer " + o.key
	}
	var out oaResponse
	endpoint := o.base + "/chat/completions"
	if err := doJSON(ctx, o.client, endpoint, headers, o.key, body, &out); err != nil {
		if useFormat && responseFormatUnsupported(err) {
			o.skipResponseFormat.Store(true)
			body.ResponseFormat = nil
			out = oaResponse{}
			if err2 := doJSON(ctx, o.client, endpoint, headers, o.key, body, &out); err2 != nil {
				return Response{}, err2
			}
		} else {
			return Response{}, err
		}
	}
	if len(out.Choices) == 0 {
		d := "no choices in the response"
		if len(out.Error) > 0 {
			if m := errorMessage([]byte(`{"error":` + string(out.Error) + `}`)); m != "" {
				d = m
			}
		}
		return Response{}, &Error{Kind: ErrBadResponse, Status: http.StatusOK, Detail: cleanDetail(d, o.key)}
	}
	msg := out.Choices[0].Message
	var resp Response
	if msg.Content != nil {
		resp.Text = *msg.Content
	}
	for _, tc := range msg.ToolCalls {
		args := ""
		if tc.Function.Arguments != nil {
			args = *tc.Function.Arguments
		}
		raw := json.RawMessage(args)
		if len(raw) == 0 {
			raw = json.RawMessage(`{}`)
		}
		if !json.Valid(raw) {
			return Response{}, fmt.Errorf("%w: tool call %q has invalid JSON arguments", ErrBadResponse, tc.Function.Name)
		}
		resp.ToolCalls = append(resp.ToolCalls, ToolCall{ID: tc.ID, Name: tc.Function.Name, Args: raw})
	}
	resp.Usage = Usage{InputTokens: out.Usage.PromptTokens, OutputTokens: out.Usage.CompletionTokens}
	return resp, nil
}

// responseFormatUnsupported reports an HTTP 400 whose short detail mentions
// response_format or json_schema (local/compatible servers that reject the
// field). Detail is already clipped and never holds the full body.
func responseFormatUnsupported(err error) bool {
	var pe *Error
	if !errors.As(err, &pe) || pe.Status != http.StatusBadRequest {
		return false
	}
	d := strings.ToLower(pe.Detail)
	return strings.Contains(d, "response_format") || strings.Contains(d, "json_schema")
}
