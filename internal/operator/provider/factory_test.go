package provider

import (
	"context"
	"errors"
	"net"
	"testing"
)

// The package default lookup fails, so no test reaches the real resolver.
func init() {
	lookupIP = func(context.Context, string) ([]net.IP, error) {
		return nil, errors.New("lookup disabled in tests")
	}
}

// withLookup replaces lookupIP for one test.
func withLookup(t *testing.T, fn func(context.Context, string) ([]net.IP, error)) {
	t.Helper()
	old := lookupIP
	lookupIP = fn
	t.Cleanup(func() { lookupIP = old })
}

func ips(s ...string) []net.IP {
	out := make([]net.IP, 0, len(s))
	for _, x := range s {
		out = append(out, net.ParseIP(x))
	}
	return out
}

func TestLocalServiceNameByResolvedAddress(t *testing.T) {
	tests := []struct {
		name   string
		addrs  []net.IP
		err    error
		wantOK bool
	}{
		{"private address", ips("172.18.0.5"), nil, true},
		{"all private addresses", ips("10.0.0.2", "192.168.1.9"), nil, true},
		{"one public address among private", ips("10.0.0.2", "8.8.8.8"), nil, false},
		{"public address", ips("8.8.8.8"), nil, false},
		{"lookup error", nil, errors.New("no such host"), false},
		{"no addresses", nil, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withLookup(t, func(context.Context, string) ([]net.IP, error) {
				return tt.addrs, tt.err
			})
			p, err := New(Config{Kind: "local", BaseURL: "http://llm:11434/v1", Model: "m"})
			if tt.wantOK {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if !p.Local() {
					t.Fatal("Local() = false, want true")
				}
				return
			}
			if err == nil {
				t.Fatal("accepted a name that is not local")
			}
		})
	}
}

func TestLocalhostIsAcceptedWithoutLookup(t *testing.T) {
	withLookup(t, func(context.Context, string) ([]net.IP, error) {
		t.Fatal("lookup called for localhost")
		return nil, nil
	})
	p, err := New(Config{Kind: "local", BaseURL: "http://localhost:11434/v1", Model: "m"})
	if err != nil || !p.Local() {
		t.Fatalf("localhost: %v %v", p, err)
	}
}

func TestLiteralPublicIPIsRefusedWithoutLookup(t *testing.T) {
	withLookup(t, func(context.Context, string) ([]net.IP, error) {
		t.Fatal("lookup called for a literal IP")
		return nil, nil
	})
	if _, err := New(Config{Kind: "local", BaseURL: "http://8.8.8.8:11434/v1", Model: "m"}); err == nil {
		t.Fatal("plain http to public 8.8.8.8 was accepted")
	}
}

func TestOnlyLocalKindResolvesNames(t *testing.T) {
	withLookup(t, func(context.Context, string) ([]net.IP, error) {
		t.Fatal("lookup called for a remote provider")
		return nil, nil
	})
	if _, err := New(Config{Kind: "anthropic", Model: "m", APIKey: "k"}); err != nil {
		t.Fatal(err)
	}
	if p, err := New(Config{Kind: "openai", Model: "m", APIKey: "k"}); err != nil || p.Local() {
		t.Fatalf("openai default: %v %v", p, err)
	}
	if _, err := New(Config{Kind: "openai", Model: "m", APIKey: "k", BaseURL: "https://api.example.com/v1"}); err != nil {
		t.Fatal(err)
	}
}
