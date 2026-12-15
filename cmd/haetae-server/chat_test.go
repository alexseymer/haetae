package main

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/alexseymer/haetae/internal/store"
)

const (
	testWebhookSecret = "0123456789abcdef0123456789abcdef"
	testNtfyToken     = "tk_test_0123456789abcdef"
)

func TestOrgChannelsFromEnv(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cases := []struct {
		name      string
		env       map[string]string
		wantNames []string
		wantErr   bool
	}{
		{name: "none set gives no channels", env: map[string]string{}},
		{
			name:      "webhook URL and secret give a webhook channel",
			env:       map[string]string{"HAETAE_WEBHOOK_URL": "https://hooks.example.com/h", "HAETAE_WEBHOOK_SECRET": testWebhookSecret},
			wantNames: []string{store.ChannelWebhook},
		},
		{
			name:    "webhook URL without secret is refused",
			env:     map[string]string{"HAETAE_WEBHOOK_URL": "https://hooks.example.com/h"},
			wantErr: true,
		},
		{
			name:    "webhook secret without URL is refused",
			env:     map[string]string{"HAETAE_WEBHOOK_SECRET": testWebhookSecret},
			wantErr: true,
		},
		{
			name:    "webhook secret under 32 bytes is refused",
			env:     map[string]string{"HAETAE_WEBHOOK_URL": "https://hooks.example.com/h", "HAETAE_WEBHOOK_SECRET": "short"},
			wantErr: true,
		},
		{
			name:    "webhook plain http URL is refused",
			env:     map[string]string{"HAETAE_WEBHOOK_URL": "http://hooks.example.com/h", "HAETAE_WEBHOOK_SECRET": testWebhookSecret},
			wantErr: true,
		},
		{
			name:      "ntfy URL and topic give an ntfy channel",
			env:       map[string]string{"HAETAE_NTFY_URL": "https://ntfy.example.com", "HAETAE_NTFY_TOPIC": "haetae-alerts"},
			wantNames: []string{store.ChannelNtfy},
		},
		{
			name:      "ntfy with token still gives an ntfy channel",
			env:       map[string]string{"HAETAE_NTFY_URL": "https://ntfy.example.com", "HAETAE_NTFY_TOPIC": "haetae-alerts", "HAETAE_NTFY_TOKEN": testNtfyToken},
			wantNames: []string{store.ChannelNtfy},
		},
		{
			name:    "ntfy URL without topic is refused",
			env:     map[string]string{"HAETAE_NTFY_URL": "https://ntfy.example.com"},
			wantErr: true,
		},
		{
			name:    "ntfy topic without URL is refused",
			env:     map[string]string{"HAETAE_NTFY_TOPIC": "haetae-alerts"},
			wantErr: true,
		},
		{
			name:    "ntfy token without URL and topic is refused",
			env:     map[string]string{"HAETAE_NTFY_TOKEN": testNtfyToken},
			wantErr: true,
		},
		{
			name:    "ntfy topic with a slash is refused",
			env:     map[string]string{"HAETAE_NTFY_URL": "https://ntfy.example.com", "HAETAE_NTFY_TOPIC": "a/b"},
			wantErr: true,
		},
		{
			name: "both org channels give two channels",
			env: map[string]string{
				"HAETAE_WEBHOOK_URL": "https://hooks.example.com/h", "HAETAE_WEBHOOK_SECRET": testWebhookSecret,
				"HAETAE_NTFY_URL": "https://ntfy.example.com", "HAETAE_NTFY_TOPIC": "haetae-alerts",
			},
			wantNames: []string{store.ChannelWebhook, store.ChannelNtfy},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			getenv := func(k string) string { return c.env[k] }
			chans, err := orgChannelsFromEnv(getenv, log)
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, c.wantErr)
			}
			if err != nil {
				for _, secret := range []string{testWebhookSecret, testNtfyToken, "hooks.example.com", "haetae-alerts"} {
					if strings.Contains(err.Error(), secret) {
						t.Fatalf("error leaks %q: %v", secret, err)
					}
				}
				return
			}
			var got []string
			for _, ch := range chans {
				got = append(got, ch.Name())
			}
			if strings.Join(got, ",") != strings.Join(c.wantNames, ",") {
				t.Fatalf("channels = %v, want %v", got, c.wantNames)
			}
		})
	}
}
