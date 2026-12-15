package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/alexseymer/haetae/internal/chat"
	"github.com/alexseymer/haetae/internal/chat/email"
	"github.com/alexseymer/haetae/internal/chat/ntfy"
	"github.com/alexseymer/haetae/internal/chat/signal"
	"github.com/alexseymer/haetae/internal/chat/slack"
	"github.com/alexseymer/haetae/internal/chat/telegram"
	"github.com/alexseymer/haetae/internal/chat/web"
	"github.com/alexseymer/haetae/internal/chat/webhook"
	"github.com/alexseymer/haetae/internal/store"
)

// startChat builds configured chat channels from the environment and runs the
// delivery / inbound loops until ctx ends. Channels without env config are
// omitted and make no network calls. The returned service implements
// alerts.Notifier and briefing.Enqueuer.
func startChat(ctx context.Context, st *store.Store, dataDir string, log *slog.Logger) (*chat.Service, error) {
	orgChannels, err := orgChannelsFromEnv(os.Getenv, log)
	if err != nil {
		return nil, err
	}
	secret, err := chat.LoadOrCreateChatSecret(dataDir)
	if err != nil {
		return nil, fmt.Errorf("chat secret: %w", err)
	}
	publicURL := envOr("HAETAE_PUBLIC_URL", envOr("HAETAE_WEB_URL", ""))
	if err := chat.ValidatePublicURL(publicURL); err != nil {
		return nil, err
	}
	if u := os.Getenv("HAETAE_SIGNAL_URL"); u != "" {
		if err := signal.ValidateURL(u); err != nil {
			return nil, err
		}
	}

	channels, attach := buildChatChannels(publicURL)
	channels = append(channels, orgChannels...)
	svc := chat.New(chat.Config{
		Store:     st,
		Secret:    secret,
		PublicURL: publicURL,
		Log:       log.With("component", "chat"),
		Channels:  channels,
	})
	attach(svc)

	go func() {
		if err := svc.Run(ctx); err != nil && ctx.Err() == nil {
			log.Error("chat service stopped", "err", err)
		}
	}()
	log.Info("chat service started", "channels", svc.ChannelNames())
	return svc, nil
}

// orgChannelsFromEnv builds the organisation-level channels, the webhook and
// ntfy (D-62). Each is off unless its variables are set. A partial setting, or
// a value the channel refuses, is an error, so the server does not start with
// a destination that silently sends nothing. Errors never repeat a URL,
// secret or token.
func orgChannelsFromEnv(getenv func(string) string, log *slog.Logger) ([]chat.Channel, error) {
	var out []chat.Channel

	whURL, whSecret := getenv("HAETAE_WEBHOOK_URL"), getenv("HAETAE_WEBHOOK_SECRET")
	switch {
	case whURL == "" && whSecret == "":
	case whURL == "" || whSecret == "":
		return nil, errors.New("HAETAE_WEBHOOK_URL and HAETAE_WEBHOOK_SECRET must be set together")
	default:
		ch, err := webhook.New(webhook.Config{URL: whURL, Secret: whSecret})
		if err != nil {
			return nil, fmt.Errorf("webhook channel: %w", err)
		}
		out = append(out, ch)
		log.Info("webhook channel on")
	}

	ntfyURL, ntfyTopic, ntfyToken := getenv("HAETAE_NTFY_URL"), getenv("HAETAE_NTFY_TOPIC"), getenv("HAETAE_NTFY_TOKEN")
	switch {
	case ntfyURL == "" && ntfyTopic == "":
		if ntfyToken != "" {
			return nil, errors.New("HAETAE_NTFY_TOKEN needs HAETAE_NTFY_URL and HAETAE_NTFY_TOPIC")
		}
	case ntfyURL == "" || ntfyTopic == "":
		return nil, errors.New("HAETAE_NTFY_URL and HAETAE_NTFY_TOPIC must be set together")
	default:
		ch, err := ntfy.New(ntfy.Config{BaseURL: ntfyURL, Topic: ntfyTopic, Token: ntfyToken})
		if err != nil {
			return nil, fmt.Errorf("ntfy channel: %w", err)
		}
		out = append(out, ch)
		log.Info("ntfy channel on")
	}
	return out, nil
}

func buildChatChannels(publicURL string) (channels []chat.Channel, attach func(*chat.Service)) {
	channels = []chat.Channel{web.Channel{}}
	var (
		tg  *telegram.Channel
		sl  *slack.Channel
		sig *signal.Channel
	)

	if tok := os.Getenv("HAETAE_TELEGRAM_TOKEN"); tok != "" {
		tg = &telegram.Channel{
			Token:   tok,
			BaseURL: chat.ResolveTelegramBaseURL(os.Getenv, slog.Default()),
			Client:  chat.NewHTTPClient(0),
		}
		channels = append(channels, tg)
	}
	appTok := os.Getenv("HAETAE_SLACK_APP_TOKEN")
	botTok := os.Getenv("HAETAE_SLACK_BOT_TOKEN")
	if appTok != "" && botTok != "" {
		sl = &slack.Channel{AppToken: appTok, BotToken: botTok, Client: chat.NewHTTPClient(0)}
		channels = append(channels, sl)
	}
	if addr := os.Getenv("HAETAE_SMTP_ADDR"); addr != "" && os.Getenv("HAETAE_SMTP_FROM") != "" {
		channels = append(channels, email.New(email.Config{
			Addr:      addr,
			User:      os.Getenv("HAETAE_SMTP_USER"),
			Pass:      os.Getenv("HAETAE_SMTP_PASS"),
			From:      os.Getenv("HAETAE_SMTP_FROM"),
			PublicURL: publicURL,
			Insecure:  os.Getenv("HAETAE_SMTP_INSECURE") == "1",
		}))
	}
	if u := os.Getenv("HAETAE_SIGNAL_URL"); u != "" {
		sig = &signal.Channel{
			URL:     u,
			Account: os.Getenv("HAETAE_SIGNAL_ACCOUNT"),
			Client:  chat.NewHTTPClient(0),
		}
		channels = append(channels, sig)
	}

	attach = func(svc *chat.Service) {
		if tg != nil {
			tg.Handler = svc
		}
		if sl != nil {
			sl.Handler = svc
		}
		if sig != nil {
			sig.Handler = svc
		}
	}
	return channels, attach
}
