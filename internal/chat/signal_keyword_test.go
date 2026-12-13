//go:build integration

package chat_test

import (
	"context"
	"testing"

	"github.com/alexseymer/haetae/internal/chat"
	"github.com/alexseymer/haetae/internal/chat/web"
	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/store/storetest"
)

// Unlinked Signal keyword (ack) must produce no reply and must not apply an action.
// Linked admin ack must acknowledge through the real chat service.
func TestSignalKeywordUnlinkedSilentLinkedAck(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, host, admin := seedOrg(t, s, "sig-kw-org", "admin@sigkw.test")
	secret := []byte("0123456789abcdef0123456789abcdef")
	svc := chat.New(chat.Config{
		Store: s, Secret: secret, Channels: []chat.Channel{web.Channel{}},
	})

	inc, err := s.InsertIncidentForTest(ctx, store.Incident{
		OrgID: org.ID, HostID: host.ID, Title: "t", Severity: store.SeverityHigh, State: "open",
	})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := s.EnqueueChatMessage(ctx, store.ChatMessage{
		OrgID: org.ID, Channel: store.ChannelSignal, Kind: store.KindIncident,
		Body: "hi", IncidentID: &inc.ID,
		Actions: []store.ChatAction{{ID: "ack", Label: "Ack"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ref := chat.ShortRef(msg.ID)

	reply, err := svc.HandleSignalKeyword(ctx, store.ChannelSignal, "+15559999999", "ack", ref)
	if err != nil || reply != "" {
		t.Fatalf("unlinked want silent, got %q %v", reply, err)
	}

	// Nothing consumed: a later linked ack must still succeed.
	linkAndAccount(t, s, svc, org.ID, admin.ID, store.ChannelSignal, "+15551112222")
	reply, err = svc.HandleSignalKeyword(ctx, store.ChannelSignal, "+15551112222", "ack", ref)
	if err != nil || reply != "Acknowledged." {
		t.Fatalf("linked ack: %q %v", reply, err)
	}
}
