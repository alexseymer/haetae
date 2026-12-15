//go:build integration

package chat_test

import (
	"context"
	"sync"
	"testing"

	"github.com/alexseymer/haetae/internal/chat"
	"github.com/alexseymer/haetae/internal/chat/web"
	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/store/storetest"
	"github.com/google/uuid"
)

// fakeChannel records what it is asked to send. orgLevel selects the
// organisation-level fan-out in EnqueueMessage.
type fakeChannel struct {
	name     string
	orgLevel bool

	mu   sync.Mutex
	sent []store.ChatMessage
}

func (f *fakeChannel) Name() string   { return f.name }
func (f *fakeChannel) OrgLevel() bool { return f.orgLevel }
func (f *fakeChannel) Run(context.Context) error {
	return nil
}
func (f *fakeChannel) Send(_ context.Context, m store.ChatMessage, _ *store.ChatAccount) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, m)
	return nil
}

func (f *fakeChannel) sentCopy() []store.ChatMessage {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]store.ChatMessage(nil), f.sent...)
}

func TestOrgChannelFanOut(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, _, _ := seedOrg(t, s, "orgfan", "a@orgfan.test")
	secret := []byte("0123456789abcdef0123456789abcdef")

	hook := &fakeChannel{name: store.ChannelWebhook, orgLevel: true}
	ntfy := &fakeChannel{name: store.ChannelNtfy, orgLevel: true}
	// No verified account exists for email, so it must produce no rows.
	mail := &fakeChannel{name: store.ChannelEmail}
	svc := chat.New(chat.Config{
		Store:    s,
		Secret:   secret,
		Channels: []chat.Channel{web.Channel{}, hook, ntfy, mail},
	})

	if err := svc.EnqueueMessage(ctx, org.ID, store.ChatMessage{
		Kind:           store.KindIncident,
		Body:           "[HIGH] disk full",
		IdempotencyKey: "fanout-test-1",
		// Approval buttons: must never reach an organisation-level channel.
		Actions: []store.ChatAction{{ID: "ack", Label: "Acknowledge"}},
	}); err != nil {
		t.Fatal(err)
	}

	// ListMessages reads the web feed only, so the org-level rows are observed
	// through delivery: the rows come back from the database as the queue loads them.
	svc.DeliverOnceForTest(ctx)

	for _, ch := range []*fakeChannel{hook, ntfy} {
		got := ch.sentCopy()
		if len(got) != 1 {
			t.Fatalf("%s sent %d messages, want 1", ch.name, len(got))
		}
		if len(got[0].Actions) != 0 {
			t.Fatalf("%s received %d actions, want none", ch.name, len(got[0].Actions))
		}
		if got[0].AccountID != nil {
			t.Fatalf("%s message has an account", ch.name)
		}
	}
	if len(mail.sentCopy()) != 0 {
		t.Fatal("email got a message without an account")
	}
}

func TestOrgChannelRowAcceptedByMigration(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, _, _ := seedOrg(t, s, "orgrow", "a@orgrow.test")

	for _, ch := range []string{store.ChannelWebhook, store.ChannelNtfy} {
		m, err := s.EnqueueChatMessage(ctx, store.ChatMessage{
			ID:      uuid.New(),
			OrgID:   org.ID,
			Channel: ch,
			Kind:    store.KindText,
			Body:    "hello",
		})
		if err != nil {
			t.Fatalf("%s row rejected: %v", ch, err)
		}
		if m.AccountID != nil {
			t.Fatalf("%s row has an account id", ch)
		}
	}
}

// An incident reaches an organisation-level channel too, as one account-less
// message without approval actions.
func TestIncidentChangedReachesOrgLevelChannels(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, host, _ := seedOrg(t, s, "orginc", "a@orginc.test")

	hook := &fakeChannel{name: store.ChannelWebhook, orgLevel: true}
	svc := chat.New(chat.Config{
		Store:    s,
		Secret:   []byte("0123456789abcdef0123456789abcdef"),
		Channels: []chat.Channel{web.Channel{}, hook},
	})
	inc, err := s.InsertIncidentForTest(ctx, store.Incident{
		OrgID: org.ID, HostID: host.ID, Title: "disk full", Severity: store.SeverityHigh, State: "open",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.IncidentChanged(ctx, org.ID, inc, nil); err != nil {
		t.Fatal(err)
	}
	svc.DeliverOnceForTest(ctx)

	got := hook.sentCopy()
	if len(got) != 1 {
		t.Fatalf("webhook received %d messages, want 1", len(got))
	}
	if len(got[0].Actions) != 0 {
		t.Fatalf("webhook received %d approval actions, want none", len(got[0].Actions))
	}
	if got[0].AccountID != nil || got[0].Kind != store.KindIncident {
		t.Fatalf("unexpected message: account=%v kind=%q", got[0].AccountID, got[0].Kind)
	}
}
