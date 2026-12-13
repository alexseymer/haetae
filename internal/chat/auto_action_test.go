package chat

import (
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/alexseymer/haetae/internal/operator"
	"github.com/alexseymer/haetae/internal/store"
	"github.com/google/uuid"
)

func TestFormatAutoActionBodyFixedTemplate(t *testing.T) {
	id := uuid.MustParse("11111111-1111-1111-1111-111111111111")
	n := operator.AutoActionNotice{
		OrgID:         uuid.New(),
		ActionID:      id,
		HostID:        uuid.New(),
		HostName:      "hel1-prod",
		ContainerID:   "abcdef0123456789",
		ContainerName: "shop-api",
		Kind:          operator.ActionRestartContainer,
		At:            time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC),
	}
	body := formatAutoActionBody("https://haetae.test", n)
	if !strings.Contains(body, "shop-api") || !strings.Contains(body, "hel1-prod") {
		t.Fatalf("missing host/container: %q", body)
	}
	if !strings.Contains(body, "2026-05-01T12:00:00Z") || !strings.Contains(body, "(restart)") {
		t.Fatalf("missing time/action: %q", body)
	}
	wantLink := "https://haetae.test/settings?tab=operator"
	if !strings.Contains(body, wantLink) {
		t.Fatalf("missing settings link: %q", body)
	}
	if strings.Contains(body, "&action=") || strings.Contains(body, id.String()) {
		t.Fatalf("action query must not appear in link: %q", body)
	}
	n.ContainerName = ""
	body = formatAutoActionBody("https://haetae.test/", n)
	if !strings.Contains(body, "abcdef012345") {
		t.Fatalf("expected truncated id when name empty: %q", body)
	}
}

func TestFormatAutoActionBodyStripsFormatChars(t *testing.T) {
	n := operator.AutoActionNotice{
		ActionID:      uuid.New(),
		HostName:      "host\u202e\u200bname",
		ContainerName: "c\u2028ont\u2029ainer\u200b",
		At:            time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC),
	}
	body := formatAutoActionBody("https://haetae.test", n)
	for _, r := range body {
		if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			t.Fatalf("format/separator rune U+%04X left in body: %q", r, body)
		}
	}
	if !strings.Contains(body, "hostname") || !strings.Contains(body, "container") {
		t.Fatalf("expected stripped names kept readable: %q", body)
	}
}

func TestAutoActionNoticeChannelRendering(t *testing.T) {
	hostile := "<!channel><@U123><b>x</b>& *bold* `code` \u202e\u200b\nevil\n" + strings.Repeat("字", 500)
	n := operator.AutoActionNotice{
		OrgID:         uuid.New(),
		ActionID:      uuid.New(),
		HostID:        uuid.New(),
		HostName:      hostile,
		ContainerID:   "abcdef0123456789",
		ContainerName: "/" + hostile,
		Kind:          operator.ActionRestartContainer,
		At:            time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC),
	}
	const publicURL = "https://haetae.test"
	raw := formatAutoActionBody(publicURL, n)
	wantLink := publicURL + "/settings?tab=operator"
	if !strings.Contains(raw, wantLink) {
		t.Fatalf("missing haetae link in raw body: %q", raw)
	}
	if strings.Contains(raw, "&action=") {
		t.Fatalf("action query in link: %q", raw)
	}
	for _, r := range raw {
		if r < 0x20 && r != '\n' && r != '\t' {
			t.Fatalf("control rune U+%04X in raw body", r)
		}
		if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			t.Fatalf("format rune U+%04X in raw body", r)
		}
	}
	if utf8.RuneCountInString(raw) > maxBodyRunes {
		t.Fatalf("raw body too long: %d", utf8.RuneCountInString(raw))
	}

	channels := []string{
		store.ChannelWeb,
		store.ChannelTelegram,
		store.ChannelSlack,
		store.ChannelEmail,
		store.ChannelSignal,
	}
	for _, ch := range channels {
		got := escapeLines(ch, raw)
		if utf8.RuneCountInString(got) > maxBodyRunes {
			t.Errorf("%s: body too long: %d", ch, utf8.RuneCountInString(got))
		}
		if !strings.Contains(got, wantLink) && !strings.Contains(got, "settings?tab=operator") {
			t.Errorf("%s: haetae settings link missing: %q", ch, got)
		}
		if strings.Contains(got, "&action=") {
			t.Errorf("%s: action query leaked: %q", ch, got)
		}
		if strings.Contains(got, "<!channel>") || strings.Contains(got, "<@U123>") || strings.Contains(got, "<@U") {
			t.Errorf("%s: mention leaked: %q", ch, got)
		}
		if strings.Contains(got, "<b>") || strings.Contains(got, "</b>") || strings.Contains(got, "<a ") {
			t.Errorf("%s: HTML markup leaked: %q", ch, got)
		}
		for _, r := range got {
			if r < 0x20 && r != '\n' && r != '\t' {
				t.Errorf("%s: control rune U+%04X", ch, r)
				break
			}
			if unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
				t.Errorf("%s: separator rune U+%04X", ch, r)
				break
			}
			if unicode.Is(unicode.Cf, r) {
				// Slack mention breaker inserts U+200B after escaping.
				if ch == store.ChannelSlack && r == '\u200b' {
					continue
				}
				t.Errorf("%s: unexpected format rune U+%04X", ch, r)
				break
			}
		}
		switch ch {
		case store.ChannelTelegram:
			// Angles are stripped in sanitize; remaining '&' must be escaped.
			if strings.Contains(got, "<") || strings.Contains(got, ">") {
				t.Errorf("telegram: raw angles: %q", got)
			}
			if strings.Contains(got, "&") && !strings.Contains(got, "&amp;") {
				t.Errorf("telegram: unescaped ampersand: %q", got)
			}
		case store.ChannelSlack:
			if strings.Contains(got, "<!channel>") || strings.Contains(got, "<@U") || strings.Contains(got, "<") {
				t.Errorf("slack: mention or raw angle: %q", got)
			}
			if !strings.Contains(got, "\\*") || !strings.Contains(got, "\\`") {
				t.Errorf("slack: expected escaped markup: %q", got)
			}
		}
	}
}
