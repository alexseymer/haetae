package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/alexseymer/haetae/internal/version"
)

// maxResponseBytes is the largest REST body a tool returns.
// The reader allows one extra byte so a body over the limit is detected
// without buffering the rest.
const maxResponseBytes = 1 << 20

var errResponseTooLarge = errors.New("response too large")

type noArgs struct{}

type hostArgs struct {
	HostID string `json:"host_id" jsonschema:"Host id, a UUID."`
}

type changesArgs struct {
	HostID string `json:"host_id" jsonschema:"Host id, a UUID."`
	Since  string `json:"since,omitempty" jsonschema:"Compare with the newest snapshot taken before this time, in RFC 3339. Omit to use the current time."`
}

type apiClient struct {
	base  *url.URL
	token string
	http  *http.Client
}

func serve(ctx context.Context, base *url.URL, token string, client *http.Client) error {
	return newMCPServer(base, token, client, version.Version).Run(ctx, &mcp.StdioTransport{})
}

func newMCPServer(base *url.URL, token string, client *http.Client, ver string) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "haetae-mcp", Version: ver}, nil)
	c := &apiClient{base: base, token: token, http: client}
	mcp.AddTool(s, readOnlyTool("list_hosts", "Lists enrolled Hosts and how many containers are running."), c.listHosts)
	mcp.AddTool(s, readOnlyTool("get_host", "Returns one Host and its log statistics."), c.getHost)
	mcp.AddTool(s, readOnlyTool("list_incidents", "Lists Incidents."), c.listIncidents)
	mcp.AddTool(s, readOnlyTool("list_alerts", "Lists Alerts. Alerts work without the AI."), c.listAlerts)
	mcp.AddTool(s, readOnlyTool("get_changes", "Compares a Host's snapshot with its state now."), c.getChanges)
	mcp.AddTool(s, readOnlyTool("list_image_updates", "Lists image-update decisions for the containers on a Host."), c.listImageUpdates)
	return s
}

func readOnlyTool(name, description string) *mcp.Tool {
	return &mcp.Tool{
		Name:        name,
		Description: description,
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}
}

func (c *apiClient) listHosts(ctx context.Context, _ *mcp.CallToolRequest, _ noArgs) (*mcp.CallToolResult, any, error) {
	return c.call(ctx, http.MethodGet, "/api/hosts", nil)
}

func (c *apiClient) getHost(ctx context.Context, _ *mcp.CallToolRequest, in hostArgs) (*mcp.CallToolResult, any, error) {
	path, err := hostPath(in.HostID, "")
	if err != nil {
		return nil, nil, err
	}
	return c.call(ctx, http.MethodGet, path, nil)
}

func (c *apiClient) listIncidents(ctx context.Context, _ *mcp.CallToolRequest, _ noArgs) (*mcp.CallToolResult, any, error) {
	return c.call(ctx, http.MethodGet, "/api/incidents", nil)
}

func (c *apiClient) listAlerts(ctx context.Context, _ *mcp.CallToolRequest, _ noArgs) (*mcp.CallToolResult, any, error) {
	return c.call(ctx, http.MethodGet, "/api/alerts", nil)
}

func (c *apiClient) getChanges(ctx context.Context, _ *mcp.CallToolRequest, in changesArgs) (*mcp.CallToolResult, any, error) {
	path, err := hostPath(in.HostID, "/changes")
	if err != nil {
		return nil, nil, err
	}
	var query url.Values
	if in.Since != "" {
		if _, err := time.Parse(time.RFC3339, in.Since); err != nil {
			return nil, nil, errors.New("since must be RFC 3339")
		}
		query = url.Values{"since": {in.Since}}
	}
	return c.call(ctx, http.MethodGet, path, query)
}

func (c *apiClient) listImageUpdates(ctx context.Context, _ *mcp.CallToolRequest, in hostArgs) (*mcp.CallToolResult, any, error) {
	path, err := hostPath(in.HostID, "/image-updates")
	if err != nil {
		return nil, nil, err
	}
	return c.call(ctx, http.MethodGet, path, nil)
}

func hostPath(id, suffix string) (string, error) {
	parsed, err := uuid.Parse(id)
	if err != nil {
		return "", errors.New("host_id must be a UUID")
	}
	return "/api/hosts/" + parsed.String() + suffix, nil
}

func (c *apiClient) call(ctx context.Context, method, path string, query url.Values) (*mcp.CallToolResult, any, error) {
	body, err := c.do(ctx, method, path, query)
	if err != nil {
		return nil, nil, err
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: body}},
	}, nil, nil
}

func (c *apiClient) do(ctx context.Context, method, path string, query url.Values) (string, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint(path, query), nil)
	if err != nil {
		return "", errors.New(redactToken(err.Error(), c.token))
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return "", errors.New(redactToken(err.Error(), c.token))
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return "", errors.New(redactToken(err.Error(), c.token))
	}
	if len(body) > maxResponseBytes {
		return "", errResponseTooLarge
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", apiError(resp.StatusCode, body, c.token)
	}
	return redactToken(string(body), c.token), nil
}

func (c *apiClient) endpoint(path string, query url.Values) string {
	u := *c.base
	u.User = nil
	u.Path = path
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	return u.String()
}

func apiError(status int, body []byte, token string) error {
	msg := redactToken(jsonErrorField(body), token)
	if status == http.StatusForbidden {
		if msg == "" {
			return errors.New("forbidden")
		}
		return errors.New(msg)
	}
	if msg != "" {
		return fmt.Errorf("haetae returned %d: %s", status, msg)
	}
	return fmt.Errorf("haetae returned %d", status)
}

func jsonErrorField(body []byte) string {
	var payload struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return ""
	}
	return payload.Error
}

func redactToken(msg, token string) string {
	if token == "" || msg == "" {
		return msg
	}
	return strings.ReplaceAll(msg, token, "[redacted]")
}
