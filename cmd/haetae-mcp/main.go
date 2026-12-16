// Command haetae-mcp is a read-only MCP server for the Haetae REST API.
// It speaks MCP over stdin and stdout, holds no database access, and
// never calls a write method.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unicode"
)

const httpTimeout = 30 * time.Second

// appConfig is the process configuration. The token is never written to
// an error string.
type appConfig struct {
	base   *url.URL
	token  string
	caFile string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Getenv, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, getenv func(string) string, stderr io.Writer) int {
	cfg, err := loadConfig(getenv)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 2
	}
	client, err := newHTTPClient(cfg.caFile)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, redactToken(err.Error(), cfg.token))
		return 2
	}
	if err := serve(ctx, cfg.base, cfg.token, client); err != nil {
		_, _ = fmt.Fprintln(stderr, redactToken(err.Error(), cfg.token))
		return 1
	}
	return 0
}

func loadConfig(getenv func(string) string) (appConfig, error) {
	base, err := validateBaseURL(getenv("HAETAE_URL"))
	if err != nil {
		return appConfig{}, err
	}
	token := getenv("HAETAE_TOKEN")
	if err := validateToken(token); err != nil {
		return appConfig{}, err
	}
	return appConfig{
		base:   base,
		token:  token,
		caFile: strings.TrimSpace(getenv("HAETAE_CA_FILE")),
	}, nil
}

// validateBaseURL checks HAETAE_URL.
// The scheme must be https. http is allowed only when the host is
// localhost or 127.0.0.1, so a server on this machine and the tests
// (httptest) can run without TLS. The value must be an origin: no
// username, password, path, query or fragment.
func validateBaseURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("HAETAE_URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return nil, errBaseURL
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	switch scheme {
	case "https":
	case "http":
		if host != "localhost" && host != "127.0.0.1" {
			return nil, errBaseURL
		}
	default:
		return nil, errBaseURL
	}
	if u.User != nil {
		return nil, errors.New("HAETAE_URL must not include a username or password")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("HAETAE_URL must be the server origin, without a path, query or fragment")
	}
	u.Scheme = scheme
	return u, nil
}

var errBaseURL = errors.New("HAETAE_URL must be an https URL (http is allowed only for localhost and 127.0.0.1)")

func validateToken(token string) error {
	if strings.TrimSpace(token) == "" {
		return errors.New("HAETAE_TOKEN is required")
	}
	if !strings.HasPrefix(token, "hae_") {
		return errors.New("HAETAE_TOKEN must start with hae_")
	}
	for _, r := range token {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return errors.New("HAETAE_TOKEN is invalid")
		}
	}
	return nil
}

func newHTTPClient(caFile string) (*http.Client, error) {
	// Redirects are not followed. The server is configured by origin, and a
	// redirect would let a response send this program, and the answer of
	// another URL, to somewhere the operator did not choose.
	client := &http.Client{
		Timeout: httpTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if caFile == "" {
		return client, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	pem, err := os.ReadFile(caFile) //nolint:gosec // G304: HAETAE_CA_FILE is the operator's CA path, not tool input
	if err != nil {
		return nil, fmt.Errorf("HAETAE_CA_FILE: %w", err)
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("HAETAE_CA_FILE: no certificates found")
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("HAETAE_CA_FILE: HTTP transport is not configurable")
	}
	transport := base.Clone()
	transport.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
	}
	client.Transport = transport
	return client, nil
}
