// Package kev downloads an opt-in known-exploited catalogue (CISA KEV).
// With HAETAE_VULN_KEV_URL unset, Start returns without a request or a loop.
package kev

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/alexseymer/haetae/internal/store"
)

const (
	envURL       = "HAETAE_VULN_KEV_URL"
	fetchTimeout = 60 * time.Second
	refreshEvery = 24 * time.Hour
	maxRedirects = 3
	maxBody      = 20 << 20 // 20 MiB
)

// Entry is one valid catalogue row.
type Entry struct {
	CVEID     string
	DateAdded time.Time
}

// Catalogue is the store surface the daily loop writes.
type Catalogue interface {
	ReplaceKEV(ctx context.Context, entries []store.KEVEntry) error
}

var cveIDPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// ValidateURL accepts an https URL with a host and no userinfo.
// http is accepted only for localhost and 127.0.0.1 so tests can use httptest.
func ValidateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("%s: must be an https URL with a host", envURL)
	}
	if u.User != nil {
		return fmt.Errorf("%s: must not include a username or password", envURL)
	}
	if u.Scheme == "http" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" {
		return fmt.Errorf("%s: http is only allowed for localhost", envURL)
	}
	return nil
}

// NewClient is the catalogue client. timeout <= 0 uses the 60s production limit.
// Redirects may not leave https, and more than 3 are refused. No cookie jar.
func NewClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = fetchTimeout
	}
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: checkRedirect,
	}
}

func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > maxRedirects {
		return errors.New("kev: more than 3 redirects")
	}
	if req.URL == nil || req.URL.Scheme != "https" {
		return errors.New("kev: refusing redirect to non-https")
	}
	if req.URL.User != nil {
		return errors.New("kev: refusing redirect with userinfo")
	}
	req.Header.Del("Cookie")
	req.Header.Del("Authorization")
	return nil
}

// scrubURLError removes a password from the URL inside a *url.Error. net/http
// puts the raw Location of a redirect there, even one that checkRedirect
// refuses because it names userinfo, and the loop logs the error.
func scrubURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		if u, perr := url.Parse(ue.URL); perr == nil {
			u.User = nil
			ue.URL = u.String()
		} else {
			ue.URL = "(unparseable URL)"
		}
	}
	return err
}

func clientFor(c *http.Client) *http.Client {
	if c == nil {
		return NewClient(0)
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = fetchTimeout
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     c.Transport,
		CheckRedirect: checkRedirect,
		Jar:           nil,
	}
}

// Fetch GETs the catalogue. Invalid rows are skipped. Zero valid rows is an
// error, so the caller does not replace a good catalogue with nothing.
// The request carries no cookies and no credentials.
func Fetch(ctx context.Context, client *http.Client, rawURL string) ([]Entry, error) {
	rawURL = strings.TrimSpace(rawURL)
	if err := ValidateURL(rawURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil) //nolint:gosec // G704: the URL is operator configuration (HAETAE_VULN_KEV_URL), validated to https above, never request input
	if err != nil {
		return nil, fmt.Errorf("kev: request: %w", err)
	}
	resp, err := clientFor(client).Do(req) //nolint:gosec // G704: same operator-configured, validated URL; redirects may not leave https
	if err != nil {
		return nil, fmt.Errorf("kev: fetch: %w", scrubURLError(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody+1))
		return nil, fmt.Errorf("kev: catalogue status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("kev: read catalogue: %w", err)
	}
	if len(body) > maxBody {
		return nil, fmt.Errorf("kev: catalogue larger than %d bytes", maxBody)
	}
	var file struct {
		Vulnerabilities []struct {
			CVEID     string `json:"cveID"`
			DateAdded string `json:"dateAdded"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &file); err != nil {
		return nil, fmt.Errorf("kev: catalogue json: %w", err)
	}
	out := make([]Entry, 0, len(file.Vulnerabilities))
	seen := make(map[string]struct{}, len(file.Vulnerabilities))
	for _, row := range file.Vulnerabilities {
		if !cveIDPattern.MatchString(row.CVEID) {
			continue
		}
		if _, ok := seen[row.CVEID]; ok {
			continue
		}
		added, err := time.Parse("2006-01-02", row.DateAdded)
		if err != nil {
			continue
		}
		seen[row.CVEID] = struct{}{}
		out = append(out, Entry{CVEID: row.CVEID, DateAdded: added.UTC()})
	}
	if len(out) == 0 {
		return nil, errors.New("kev: catalogue has no valid entries")
	}
	return out, nil
}

// Start reads HAETAE_VULN_KEV_URL. Unset, it returns nil and starts nothing.
// An invalid value is an error that names the variable. A valid value starts
// the daily loop, which runs once now and then every 24 hours.
func Start(ctx context.Context, cat Catalogue, log *slog.Logger) error {
	raw := strings.TrimSpace(os.Getenv(envURL))
	if raw == "" {
		return nil
	}
	if err := ValidateURL(raw); err != nil {
		return err
	}
	if log == nil {
		log = slog.Default()
	}
	go loop(ctx, cat, raw, NewClient(fetchTimeout), log)
	return nil
}

func loop(ctx context.Context, cat Catalogue, rawURL string, client *http.Client, log *slog.Logger) {
	refresh := func() {
		if ctx.Err() != nil {
			return
		}
		entries, err := Fetch(ctx, client, rawURL)
		if err != nil {
			log.Error("kev catalogue fetch failed", "err", err)
			return
		}
		rows := make([]store.KEVEntry, len(entries))
		for i, e := range entries {
			rows[i] = store.KEVEntry{CVEID: e.CVEID, DateAdded: e.DateAdded}
		}
		if err := cat.ReplaceKEV(ctx, rows); err != nil {
			log.Error("kev catalogue replace failed", "err", err)
			return
		}
		log.Info("kev catalogue loaded", "count", len(rows))
	}
	refresh()
	ticker := time.NewTicker(refreshEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refresh()
		}
	}
}
