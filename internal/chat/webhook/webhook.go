// Package webhook delivers chat messages as signed JSON to one organisation-
// level URL (#62). The receiver verifies X-Haetae-Signature with the shared
// secret; a failed POST is an error, so the delivery queue retries it.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/alexseymer/haetae/internal/chat"
	"github.com/alexseymer/haetae/internal/store"
)

// minSecretBytes is the least HMAC key length accepted.
const minSecretBytes = 32

// maxResponseBytes bounds how much of the receiver's reply is read.
const maxResponseBytes = 4 << 10

// Config configures the webhook channel.
type Config struct {
	URL    string // https only
	Secret string // at least 32 bytes
	Now    func() time.Time
	Client *http.Client // default chat.NewHTTPClient(10 * time.Second)
}

// Channel posts each message to the configured URL. It has no linked account.
type Channel struct {
	url    string
	host   string // logged and returned in errors; the path may hold a secret
	secret []byte
	now    func() time.Time
	client *http.Client
}

// payload is the JSON body. It carries no actions: a webhook cannot show or
// accept approval buttons.
type payload struct {
	Version   int       `json:"version"`
	MessageID string    `json:"message_id"`
	OrgID     string    `json:"org_id"`
	Kind      string    `json:"kind"`
	Text      string    `json:"text"`
	CreatedAt time.Time `json:"created_at"`
}

// New validates the configuration and returns a channel.
func New(cfg Config) (*Channel, error) {
	if cfg.URL == "" {
		return nil, fmt.Errorf("webhook: URL is required")
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" || u.Scheme != "https" {
		return nil, fmt.Errorf("webhook: URL must be an absolute https URL")
	}
	if len(cfg.Secret) < minSecretBytes {
		return nil, fmt.Errorf("webhook: secret must be at least %d bytes", minSecretBytes)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Client == nil {
		cfg.Client = chat.NewHTTPClient(10 * time.Second)
	}
	return &Channel{
		url:    cfg.URL,
		host:   u.Host,
		secret: []byte(cfg.Secret),
		now:    cfg.Now,
		client: cfg.Client,
	}, nil
}

// Name returns store.ChannelWebhook.
func (c *Channel) Name() string { return store.ChannelWebhook }

// OrgLevel reports that messages go to the organisation, not to an account.
func (c *Channel) OrgLevel() bool { return true }

// Run has nothing to receive: it returns when ctx ends.
func (c *Channel) Run(ctx context.Context) error {
	<-ctx.Done()
	return nil
}

// Send POSTS one message. Any transport error or non-2xx status is an error.
// Errors name only the host: the path may hold a secret.
func (c *Channel) Send(ctx context.Context, msg store.ChatMessage, _ *store.ChatAccount) error {
	body, err := json.Marshal(payload{
		Version:   1,
		MessageID: msg.ID.String(),
		OrgID:     msg.OrgID.String(),
		Kind:      msg.Kind,
		Text:      msg.Body,
		CreatedAt: msg.CreatedAt.UTC(),
	})
	if err != nil {
		return fmt.Errorf("webhook: encode: %w", err)
	}
	ts := strconv.FormatInt(c.now().Unix(), 10)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("webhook: build request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "haetae-webhook/1")
	req.Header.Set("X-Haetae-Timestamp", ts)
	req.Header.Set("X-Haetae-Signature", "sha256="+sign(c.secret, ts, body))

	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook: POST to %s failed", c.host)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook: POST to %s: status %d", c.host, resp.StatusCode)
	}
	return nil
}

// sign returns hex(HMAC-SHA256(secret, timestamp + "." + body)).
func sign(secret []byte, ts string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}
