package kev

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alexseymer/haetae/internal/store"
)

func discardLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestValidateURL(t *testing.T) {
	ok := []string{
		"https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		"https://example.com/kev.json",
		"http://127.0.0.1:1234/kev.json",
		"http://localhost/kev.json",
	}
	for _, raw := range ok {
		if err := ValidateURL(raw); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
	bad := []string{
		"http://example.com/kev.json",
		"https://user:pass@example.com/kev.json",
		"https://user@example.com/kev.json",
		"ftp://example.com/kev.json",
		"https://",
		"not a url",
		"off",
	}
	for _, raw := range bad {
		err := ValidateURL(raw)
		if err == nil || !strings.Contains(err.Error(), envURL) {
			t.Errorf("%s: got %v, want an error naming %s", raw, err, envURL)
		}
	}
}

func TestFetchGoodFile(t *testing.T) {
	body := `{
		"title": "CISA KEV",
		"vulnerabilities": [
			{"cveID":"CVE-2024-1234","vendorProject":"Acme","dateAdded":"2024-01-15","shortDescription":"x"},
			{"cveID":"GHSA-xxxx-yyyy-zzzz","dateAdded":"2024-02-01"},
			{"cveID":"CVE-2023-1","dateAdded":"2023-05-01"},
			{"cveID":"CVE-2020-0001","dateAdded":"not-a-date"},
			{"cveID":"CVE-2020-0002","dateAdded":"2020-06-01"}
		]
	}`
	var cookie, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method %s", r.Method)
		}
		cookie = r.Header.Get("Cookie")
		auth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()

	got, err := Fetch(context.Background(), NewClient(0), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if cookie != "" || auth != "" {
		t.Fatalf("request carried credentials cookie=%q auth=%q", cookie, auth)
	}
	if len(got) != 2 {
		t.Fatalf("entries = %+v, want the two valid rows", got)
	}
	if got[0].CVEID != "CVE-2024-1234" || got[0].DateAdded.Format("2006-01-02") != "2024-01-15" {
		t.Fatalf("first = %+v", got[0])
	}
	if got[1].CVEID != "CVE-2020-0002" || got[1].DateAdded.Format("2006-01-02") != "2020-06-01" {
		t.Fatalf("second = %+v", got[1])
	}
}

func TestFetchSkipsInvalidID(t *testing.T) {
	srv := catalogueServer(t, `{"vulnerabilities":[
		{"cveID":"not-a-cve","dateAdded":"2024-01-01"},
		{"cveID":"CVE-2024-1234","dateAdded":"2024-01-02"}
	]}`)
	defer srv.Close()
	got, err := Fetch(context.Background(), nil, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].CVEID != "CVE-2024-1234" {
		t.Fatalf("got %+v", got)
	}
}

func TestFetchSkipsBadDate(t *testing.T) {
	srv := catalogueServer(t, `{"vulnerabilities":[
		{"cveID":"CVE-2024-1111","dateAdded":"15-01-2024"},
		{"cveID":"CVE-2024-2222","dateAdded":"2024-03-01"}
	]}`)
	defer srv.Close()
	got, err := Fetch(context.Background(), nil, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].CVEID != "CVE-2024-2222" {
		t.Fatalf("got %+v", got)
	}
}

func TestFetchEmptyList(t *testing.T) {
	srv := catalogueServer(t, `{"vulnerabilities":[]}`)
	defer srv.Close()
	if _, err := Fetch(context.Background(), nil, srv.URL); err == nil {
		t.Fatal("empty catalogue returned entries")
	}
}

func TestFetchOnlyInvalidRows(t *testing.T) {
	srv := catalogueServer(t, `{"vulnerabilities":[
		{"cveID":"nope","dateAdded":"2024-01-01"},
		{"cveID":"CVE-2024-1234","dateAdded":"yesterday"}
	]}`)
	defer srv.Close()
	if _, err := Fetch(context.Background(), nil, srv.URL); err == nil {
		t.Fatal("catalogue with no valid rows returned entries")
	}
}

func TestFetchOversized(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.Copy(w, io.LimitReader(zeroReader{}, maxBody+1))
	}))
	defer srv.Close()
	_, err := Fetch(context.Background(), NewClient(0), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("got %v, want oversized", err)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}

func TestFetchTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()
	client := NewClient(100 * time.Millisecond)
	start := time.Now()
	_, err := Fetch(context.Background(), client, srv.URL)
	if err == nil {
		t.Fatal("timeout returned entries")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("fetch took %s, want the short client timeout", time.Since(start))
	}
}

func TestFetchRefusesHTTPRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/known_exploited_vulnerabilities.json", http.StatusFound)
	}))
	defer srv.Close()
	_, err := Fetch(context.Background(), NewClient(time.Second), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "non-https") {
		t.Fatalf("got %v, want a refused http redirect", err)
	}
}

func TestCheckRedirectLimits(t *testing.T) {
	httpsReq, err := http.NewRequest(http.MethodGet, "https://example.com/a", nil)
	if err != nil {
		t.Fatal(err)
	}
	via := []*http.Request{httpsReq, httpsReq, httpsReq}
	if err := checkRedirect(httpsReq, via); err != nil {
		t.Fatal(err)
	}
	if err := checkRedirect(httpsReq, append(via, httpsReq)); err == nil {
		t.Fatal("fourth redirect was allowed")
	}
	user, err := http.NewRequest(http.MethodGet, "https://user:pass@example.com/a", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkRedirect(user, []*http.Request{httpsReq}); err == nil {
		t.Fatal("redirect with userinfo was allowed")
	}
}

func TestStartUnsetStartsNothing(t *testing.T) {
	t.Setenv(envURL, "")
	called := make(chan struct{}, 1)
	cat := catalogueFunc(func(context.Context, []store.KEVEntry) error {
		called <- struct{}{}
		return nil
	})
	if err := Start(context.Background(), cat, discardLog()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-called:
		t.Fatal("unset URL started the loop")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestStartInvalidURL(t *testing.T) {
	for _, raw := range []string{"http://example.com/kev.json", "off", "https://user:pass@example.com/x"} {
		t.Run(raw, func(t *testing.T) {
			t.Setenv(envURL, raw)
			err := Start(context.Background(), catalogueFunc(func(context.Context, []store.KEVEntry) error {
				t.Fatal("invalid URL started the loop")
				return nil
			}), discardLog())
			if err == nil || !strings.Contains(err.Error(), envURL) {
				t.Fatalf("got %v, want an error naming %s", err, envURL)
			}
		})
	}
}

func TestStartLoadsAtStart(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"vulnerabilities":[{"cveID":"CVE-2024-1234","dateAdded":"2024-01-15"}]}`)
	}))
	defer srv.Close()

	t.Setenv(envURL, srv.URL)
	loaded := make(chan []store.KEVEntry, 1)
	cat := catalogueFunc(func(_ context.Context, entries []store.KEVEntry) error {
		select {
		case loaded <- entries:
		default:
		}
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := Start(ctx, cat, discardLog()); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-loaded:
		if len(got) != 1 || got[0].CVEID != "CVE-2024-1234" {
			t.Fatalf("loaded %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("loop did not load at start")
	}
}

type catalogueFunc func(context.Context, []store.KEVEntry) error

func (f catalogueFunc) ReplaceKEV(ctx context.Context, entries []store.KEVEntry) error {
	return f(ctx, entries)
}

func catalogueServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
}

// A redirect can name a URL with a password. net/http puts that raw Location
// into the error, which the loop logs; the password must not get there.
func TestFetchErrorDoesNotLeakRedirectUserinfo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://user:hunter2secret@mirror.example/kev.json", http.StatusFound)
	}))
	defer srv.Close()
	_, err := Fetch(context.Background(), NewClient(time.Second), srv.URL)
	if err == nil {
		t.Fatal("redirect with userinfo was followed")
	}
	if strings.Contains(err.Error(), "hunter2secret") || strings.Contains(err.Error(), "user:") {
		t.Fatalf("error leaks the userinfo: %v", err)
	}
	if !strings.Contains(err.Error(), "mirror.example") {
		t.Fatalf("error lost the host: %v", err)
	}
}
