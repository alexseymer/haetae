// Package signal talks to a signal-cli JSON-RPC daemon when configured.
package signal

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/alexseymer/haetae/internal/chat"
	"github.com/alexseymer/haetae/internal/store"
)

const (
	defaultIdleTimeout = 90 * time.Second
	maxSSELineBytes    = 1 << 20 // 1 MiB; oversize lines are dropped whole
	handlerQueueSize   = 8
	maxBodyRunes       = 3500 // matches chat.maxBodyRunes
	maxHTTPErrBytes    = 200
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

	// idleTimeout is the SSE read-idle watchdog; zero means defaultIdleTimeout.
	// Tests may set a short value.
	idleTimeout time.Duration

	handlerOnce sync.Once
	handlerJobs chan func()

	// linesRead counts SSE lines consumed (tests: stream progress while handlers block).
	linesRead atomic.Int64
}

// ValidateURL requires an absolute http or https HAETAE_SIGNAL_URL.
func ValidateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("HAETAE_SIGNAL_URL must be an absolute URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return nil
	default:
		return fmt.Errorf("HAETAE_SIGNAL_URL: scheme must be http or https")
	}
}

// Name returns store.ChannelSignal.
func (c *Channel) Name() string { return store.ChannelSignal }

func (c *Channel) client() *http.Client {
	if c.Client != nil {
		return c.Client
	}
	return chat.NewHTTPClient(30 * time.Second)
}

func (c *Channel) sendParams(recipient, message string) map[string]any {
	params := map[string]any{
		"recipient": []string{recipient},
		"message":   message,
	}
	if c.Account != "" {
		params["account"] = c.Account
	}
	return params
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
	_, err := c.rpc(ctx, "send", c.sendParams(account.ExternalID, body))
	return err
}

// Run receives inbound messages. When URL is signal-cli's HTTP JSON-RPC path
// (.../api/v1/rpc), it listens on the sibling SSE endpoint (.../api/v1/events).
// Otherwise it polls the JSON-RPC receive method (stubs and older setups).
func (c *Channel) Run(ctx context.Context) error {
	c.startHandlerWorker(ctx)
	if events := c.eventsURL(); events != "" {
		slog.Info("signal: receive mode", "mode", "events")
		return c.runSSE(ctx, events)
	}
	slog.Info("signal: receive mode", "mode", "polling")
	return c.runPollReceive(ctx)
}

func (c *Channel) eventsURL() string {
	const suffix = "/api/v1/rpc"
	u := strings.TrimRight(c.URL, "/")
	if !strings.HasSuffix(u, suffix) {
		return ""
	}
	events := strings.TrimSuffix(u, suffix) + "/api/v1/events"
	if c.Account != "" {
		return events + "?account=" + url.QueryEscape(c.Account)
	}
	return events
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
	defer func() { _ = resp.Body.Close() }()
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

func (c *Channel) idle() time.Duration {
	if c.idleTimeout > 0 {
		return c.idleTimeout
	}
	return defaultIdleTimeout
}

func (c *Channel) startHandlerWorker(ctx context.Context) {
	c.handlerOnce.Do(func() {
		c.handlerJobs = make(chan func(), handlerQueueSize)
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case job := <-c.handlerJobs:
					if job != nil {
						job()
					}
				}
			}
		}()
	})
}

func (c *Channel) enqueueHandler(job func()) {
	if c.handlerJobs == nil {
		job()
		return
	}
	select {
	case c.handlerJobs <- job:
	default:
		slog.Warn("signal: handler queue full, dropping event")
	}
}

func (c *Channel) readSSE(ctx context.Context, body io.ReadCloser) error {
	idle := c.idle()
	timer := time.NewTimer(idle)
	defer timer.Stop()

	watchDone := make(chan struct{})
	defer close(watchDone)
	go func() {
		select {
		case <-timer.C:
			_ = body.Close()
		case <-watchDone:
		case <-ctx.Done():
			_ = body.Close()
		}
	}()

	br := bufio.NewReaderSize(body, 64<<10)
	var dataLines []string
	resetIdle := func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(idle)
	}

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line, err := readSSELine(br, maxSSELineBytes)
		if errors.Is(err, errLineTooLong) {
			slog.Warn("signal: SSE line exceeds limit, dropping")
			resetIdle()
			c.linesRead.Add(1)
			// Discard until end of this oversize line, then continue.
			if derr := discardSSELine(br); derr != nil {
				if errors.Is(derr, io.EOF) {
					return nil
				}
				return derr
			}
			continue
		}
		resetIdle()
		if err == nil {
			c.linesRead.Add(1)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(dataLines) > 0 {
					c.dispatchSSEData(ctx, strings.Join(dataLines, "\n"))
				}
				return nil
			}
			return err
		}

		if line == "" {
			if len(dataLines) > 0 {
				payload := strings.Join(dataLines, "\n")
				dataLines = nil
				c.dispatchSSEData(ctx, payload)
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue // keepalive comment
		}
		if strings.HasPrefix(line, "event:") || strings.HasPrefix(line, "id:") {
			continue
		}
		if strings.HasPrefix(line, "data:") {
			field := strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " ")
			dataLines = append(dataLines, field)
		}
	}
}

func (c *Channel) dispatchSSEData(ctx context.Context, data string) {
	if data == "" {
		return
	}
	raw := []byte(data)
	c.enqueueHandler(func() { c.handleSSEData(ctx, raw) })
}

var errLineTooLong = fmt.Errorf("sse line too long")

// readSSELine reads one SSE line terminated by LF, CRLF, or lone CR.
// If the line exceeds max bytes before a terminator, it returns errLineTooLong
// without consuming the rest of the line (caller must discardSSELine).
func readSSELine(br *bufio.Reader, max int) (string, error) {
	var buf []byte
	for {
		b, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && len(buf) > 0 {
				return string(buf), nil
			}
			return "", err
		}
		if b == '\n' {
			return string(buf), nil
		}
		if b == '\r' {
			// CRLF: consume the following LF when present.
			if next, err := br.Peek(1); err == nil && len(next) == 1 && next[0] == '\n' {
				_, _ = br.ReadByte()
			}
			return string(buf), nil
		}
		if len(buf) >= max {
			// Put the byte back so discardSSELine sees it as part of the line.
			_ = br.UnreadByte()
			return "", errLineTooLong
		}
		buf = append(buf, b)
	}
}

func discardSSELine(br *bufio.Reader) error {
	for {
		b, err := br.ReadByte()
		if err != nil {
			return err
		}
		if b == '\n' {
			return nil
		}
		if b == '\r' {
			if next, err := br.Peek(1); err == nil && len(next) == 1 && next[0] == '\n' {
				_, _ = br.ReadByte()
			}
			return nil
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
		text = chat.LimitRunes(text, maxBodyRunes)
		fields := strings.Fields(text)
		if len(fields) >= 2 {
			if kw := strings.ToLower(fields[0]); kw == "later" || kw == "mute" || kw == "ack" || kw == "acknowledge" {
				reply, _ := c.Handler.HandleSignalKeyword(ctx, store.ChannelSignal, ext, fields[0], fields[1])
				if reply != "" {
					_, _ = c.rpc(ctx, "send", c.sendParams(ext, reply))
				}
				continue
			}
		}
		reply, _ := c.Handler.HandleInboundText(ctx, store.ChannelSignal, ext, text)
		if reply != "" {
			_, _ = c.rpc(ctx, "send", c.sendParams(ext, reply))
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
		msg := string(data)
		if len(msg) > maxHTTPErrBytes {
			msg = msg[:maxHTTPErrBytes]
		}
		return nil, fmt.Errorf("signal: HTTP %d: %s", resp.StatusCode, msg)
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
