// Package signal talks to a signal-cli JSON-RPC daemon when configured.
package signal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/alexseymer/haetae/internal/chat"
	"github.com/alexseymer/haetae/internal/store"
)

// Handler receives inbound Signal traffic.
type Handler interface {
	HandleInboundText(ctx context.Context, channel, externalID, text string) (reply string, err error)
	HandleSignalKeyword(ctx context.Context, channel, externalID, keyword, messageRef string) (reply string, err error)
}

// Channel sends and receives via signal-cli JSON-RPC.
type Channel struct {
	URL     string
	Client  *http.Client
	Handler Handler
	Account string // local signal account (optional)
}

// Name returns store.ChannelSignal.
func (c *Channel) Name() string { return store.ChannelSignal }

func (c *Channel) client() *http.Client {
	if c.Client != nil {
		return c.Client
	}
	return chat.NewHTTPClient(30 * time.Second)
}

// Send delivers a plain-text message with a short ref for keyword replies.
func (c *Channel) Send(ctx context.Context, msg store.ChatMessage, account *store.ChatAccount) error {
	if account == nil {
		return fmt.Errorf("signal: missing account")
	}
	body := msg.Body
	if msg.Kind == store.KindIncident {
		body = chat.FormatSignalHint(body, msg.ID)
	}
	params := map[string]any{
		"recipient": []string{account.ExternalID},
		"message":   body,
	}
	if c.Account != "" {
		params["account"] = c.Account
	}
	_, err := c.rpc(ctx, "send", params)
	return err
}

// Run receives inbound messages. When URL is signal-cli's HTTP JSON-RPC path
// (.../api/v1/rpc), it listens on the sibling SSE endpoint (.../api/v1/events).
// Otherwise it polls the JSON-RPC receive method (stubs and older setups).
func (c *Channel) Run(ctx context.Context) error {
	if events := c.eventsURL(); events != "" {
		return c.runSSE(ctx, events)
	}
	return c.runPollReceive(ctx)
}

func (c *Channel) eventsURL() string {
	const suffix = "/api/v1/rpc"
	u := strings.TrimRight(c.URL, "/")
	if strings.HasSuffix(u, suffix) {
		return strings.TrimSuffix(u, suffix) + "/api/v1/events"
	}
	return ""
}

func (c *Channel) runPollReceive(ctx context.Context) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		params := map[string]any{"timeout": 5}
		if c.Account != "" {
			params["account"] = c.Account
		}
		raw, err := c.rpc(ctx, "receive", params)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
			continue
		}
		c.handleReceive(ctx, raw)
	}
}

func (c *Channel) runSSE(ctx context.Context, eventsURL string) error {
	cli := c.sseClient()
	const (
		minWait = time.Second
		maxWait = 30 * time.Second
	)
	wait := minWait
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		started := time.Now()
		if err := c.streamOnce(ctx, cli, eventsURL); err != nil && ctx.Err() == nil {
			slog.Warn("signal: events stream ended", "err", err)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Every end of the stream, clean or not, waits before the next attempt, so a
		// server that closes at once or answers with an error is never hammered. A
		// stream that held for a while resets the wait.
		if time.Since(started) > maxWait {
			wait = minWait
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		if wait *= 2; wait > maxWait {
			wait = maxWait
		}
	}
}

// streamOnce opens the event stream once and reads it until it ends.
func (c *Channel) streamOnce(ctx context.Context, cli *http.Client, eventsURL string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, eventsURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return c.readSSE(ctx, resp.Body)
}

func (c *Channel) sseClient() *http.Client {
	base := c.client()
	return &http.Client{
		Timeout:       0, // SSE is a long-lived stream
		CheckRedirect: base.CheckRedirect,
		Transport:     base.Transport,
	}
}

func (c *Channel) readSSE(ctx context.Context, r io.Reader) error {
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 1024)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		n, err := r.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			for {
				i := bytes.IndexByte(buf, '\n')
				if i < 0 {
					break
				}
				line := string(bytes.TrimSpace(buf[:i]))
				buf = buf[i+1:]
				if line == "" || strings.HasPrefix(line, ":") {
					continue
				}
				if strings.HasPrefix(line, "data:") {
					data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
					if data == "" {
						continue
					}
					c.handleSSEData(ctx, []byte(data))
				}
			}
			if len(buf) > 1<<20 {
				buf = buf[:0]
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func (c *Channel) handleSSEData(ctx context.Context, data []byte) {
	// JSON-RPC notification: {"method":"receive","params":{...}}
	var note struct {
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(data, &note); err == nil && note.Method == "receive" && len(note.Params) > 0 {
		c.handleReceive(ctx, note.Params)
		return
	}
	// Bare envelope payload: {"envelope":{...}} or {"result":{"envelope":{...}}}
	c.handleReceive(ctx, data)
}

type signalEnvelope struct {
	Envelope struct {
		Source      string `json:"source"`
		DataMessage *struct {
			Message string `json:"message"`
		} `json:"dataMessage"`
	} `json:"envelope"`
}

func (c *Channel) handleReceive(ctx context.Context, raw json.RawMessage) {
	if c.Handler == nil || len(raw) == 0 || string(raw) == "null" {
		return
	}
	var envelopes []signalEnvelope
	if err := json.Unmarshal(raw, &envelopes); err != nil {
		var one signalEnvelope
		if err := json.Unmarshal(raw, &one); err != nil {
			// subscription wrapper: {"result":{"envelope":...}}
			var wrap struct {
				Result signalEnvelope `json:"result"`
			}
			if err := json.Unmarshal(raw, &wrap); err != nil || wrap.Result.Envelope.Source == "" {
				return
			}
			one = wrap.Result
		}
		envelopes = append(envelopes, one)
	}
	for _, e := range envelopes {
		if e.Envelope.DataMessage == nil {
			continue
		}
		text := strings.TrimSpace(e.Envelope.DataMessage.Message)
		ext := e.Envelope.Source
		if text == "" || ext == "" {
			continue
		}
		fields := strings.Fields(text)
		if len(fields) >= 2 {
			if kw := strings.ToLower(fields[0]); kw == "later" || kw == "mute" || kw == "ack" || kw == "acknowledge" {
				reply, _ := c.Handler.HandleSignalKeyword(ctx, store.ChannelSignal, ext, fields[0], fields[1])
				if reply != "" {
					_, _ = c.rpc(ctx, "send", map[string]any{
						"recipient": []string{ext},
						"message":   reply,
					})
				}
				continue
			}
		}
		reply, _ := c.Handler.HandleInboundText(ctx, store.ChannelSignal, ext, text)
		if reply != "" {
			_, _ = c.rpc(ctx, "send", map[string]any{
				"recipient": []string{ext},
				"message":   reply,
			})
		}
	}
}

// AccountInfo is one local account from signal-cli listAccounts.
type AccountInfo struct {
	Number string `json:"number"`
	ACI    string `json:"aci"`
}

// ListAccounts returns local signal-cli accounts (registration / link state).
func (c *Channel) ListAccounts(ctx context.Context) ([]AccountInfo, error) {
	raw, err := c.rpc(ctx, "listAccounts", map[string]any{})
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var out []AccountInfo
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("signal: listAccounts: %w", err)
	}
	return out, nil
}

func (c *Channel) rpc(ctx context.Context, method string, params map[string]any) (json.RawMessage, error) {
	reqBody, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
		"params":  params,
		"id":      1,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("signal: HTTP %d: %s", resp.StatusCode, string(data))
	}
	var out struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	if out.Error != nil {
		return nil, fmt.Errorf("signal: %s", out.Error.Message)
	}
	return out.Result, nil
}
