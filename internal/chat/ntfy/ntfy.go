// Package ntfy publishes chat messages to an ntfy topic (#62). It is an
// organisation-level destination: messages carry no account and no actions,
// because a push notification cannot accept a button press.
package ntfy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/alexseymer/haetae/internal/chat"
	"github.com/alexseymer/haetae/internal/store"
)

// maxBodyBytes bounds the message text sent in one notification.
const maxBodyBytes = 4096

// maxResponseBytes bounds how much of the server's reply is read.
const maxResponseBytes = 4 << 10

var topicPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Config configures the ntfy channel.
type Config struct {
	BaseURL string       // https, or http for a loopback host (a local ntfy)
	Topic   string       // ^[A-Za-z0-9_-]{1,64}$
	Token   string       // optional bearer token; never logged
	Client  *http.Client // default chat.NewHTTPClient(10 * time.Second)
}

// Channel posts each message to <BaseURL>/<Topic>. It has no linked account.
type Channel struct {
	base   string // BaseURL without a trailing slash
	host   string // logged and returned in errors; the URL may hold a secret
	topic  string
	token  string
	client *http.Client
}

// New validates the configuration and returns a channel.
func New(cfg Config) (*Channel, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("ntfy: BaseURL must be an absolute https URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !isLoopback(u.Hostname()) {
			return nil, fmt.Errorf("ntfy: BaseURL: http is only allowed for a loopback host")
		}
	default:
		return nil, fmt.Errorf("ntfy: BaseURL must be an absolute https URL")
	}
	if !topicPattern.MatchString(cfg.Topic) {
		return nil, fmt.Errorf("ntfy: topic must be 1 to 64 letters, digits, '_' or '-'")
	}
	if cfg.Client == nil {
		cfg.Client = chat.NewHTTPClient(10 * time.Second)
	}
	return &Channel{
		base:   strings.TrimRight(cfg.BaseURL, "/"),
		host:   u.Host,
		topic:  cfg.Topic,
		token:  cfg.Token,
		client: cfg.Client,
	}, nil
}

// isLoopback accepts the names and addresses a local ntfy is reached by.
func isLoopback(host string) bool {
	switch strings.ToLower(host) {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}

// Name returns store.ChannelNtfy.
func (c *Channel) Name() string { return store.ChannelNtfy }

// OrgLevel reports that messages go to the organisation, not to an account.
func (c *Channel) OrgLevel() bool { return true }

// Run has nothing to receive: it returns when ctx ends.
func (c *Channel) Run(ctx context.Context) error {
	<-ctx.Done()
	return nil
}

// Send publishes one message. Any transport error or non-2xx status is an
// error. Errors name only the host: the URL path is the topic.
func (c *Channel) Send(ctx context.Context, msg store.ChatMessage, _ *store.ChatAccount) error {
	priority := "default"
	if msg.Kind == store.KindIncident {
		priority = "high"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/"+c.topic,
		strings.NewReader(cutBytes(msg.Body, maxBodyBytes)))
	if err != nil {
		return fmt.Errorf("ntfy: build request")
	}
	req.Header.Set("Title", "Haetae")
	req.Header.Set("Tags", "haetae")
	req.Header.Set("Priority", priority)
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("ntfy: POST to %s failed", c.host)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("ntfy: POST to %s: status %d", c.host, resp.StatusCode)
	}
	return nil
}

// cutBytes returns s unchanged when it fits in max bytes. Otherwise it keeps
// the longest prefix that ends on a rune boundary and leaves room for an
// ellipsis.
func cutBytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	const ellipsis = "…"
	cut := max - len(ellipsis)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + ellipsis
}
