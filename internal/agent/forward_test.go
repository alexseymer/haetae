package agent

import (
	"context"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
)

// forward sends queued messages in order and returns once the context ends,
// without sending anything after that. On cancel it returns nil, not the
// context error: Outbox.Next reports ctx.Err and forward maps that to a clean
// stop, which receiveCommands-style callers treat as normal session end.
func TestForwardStopsOnContextCancel(t *testing.T) {
	out := NewOutbox(4)
	out.PutMetrics(&agentv1.MetricsBatch{Host: []*agentv1.HostMetricSample{{TsUnixMs: 1}}})
	out.PutMetrics(&agentv1.MetricsBatch{Host: []*agentv1.HostMetricSample{{TsUnixMs: 2}}})

	var mu sync.Mutex
	var got []int64
	sent := make(chan struct{}, 8)
	send := func(msg *agentv1.ConnectRequest) error {
		mu.Lock()
		got = append(got, msg.GetMetrics().GetHost()[0].GetTsUnixMs())
		mu.Unlock()
		sent <- struct{}{}
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ret := make(chan error, 1)
	go func() { ret <- forward(ctx, out, send) }()

	for range 2 {
		select {
		case <-sent:
		case <-time.After(2 * time.Second):
			t.Fatal("forward did not send the two queued messages")
		}
	}
	cancel()

	select {
	case err := <-ret:
		if err != nil {
			t.Fatalf("forward err = %v, want nil on cancel", err)
		}
	case <-time.After(time.Second):
		t.Fatal("forward did not return within 1 s of cancel")
	}

	// forward has returned, so a message queued now must not be sent.
	out.PutMetrics(&agentv1.MetricsBatch{Host: []*agentv1.HostMetricSample{{TsUnixMs: 3}}})
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("sent = %v, want [1 2] in order and nothing after cancel", got)
	}
	if len(sent) != 0 {
		t.Fatalf("send called %d more times after cancel", len(sent))
	}
}
