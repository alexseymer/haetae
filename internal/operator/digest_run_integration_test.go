//go:build integration

package operator_test

import (
	"context"
	"strings"
	"testing"

	"github.com/alexseymer/haetae/internal/operator"
	"github.com/alexseymer/haetae/internal/operator/provider"
)

// Production-path Digest AI tests: real store (no testGate), evidence in ai_evidence.

func TestRunDigestRepairThenValid(t *testing.T) {
	e := newEnv(t)
	canary := "AKIAABCDEFGHIJKLMNOP"
	f := &provider.Fake{Responses: []provider.Response{
		{Text: `not json ` + canary, Usage: provider.Usage{InputTokens: 10, OutputTokens: 5}},
		{Text: `{"statements":[{"text":"spike on api","evidence":["ev_2"]}]}`, Usage: provider.Usage{InputTokens: 10, OutputTokens: 5}},
	}}
	d, err := operator.RunDigestForTest(e.svc(f), context.Background(), e.org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !d.UsedAI || len(d.Statements) == 0 {
		t.Fatalf("digest = %+v", d)
	}
	if n := len(f.Requests()); n != 2 {
		t.Fatalf("requests = %d; want 2", n)
	}
	rf := f.Requests()[0].ResponseFormat
	if rf == nil || rf.Name != "digest" || !rf.Strict || string(rf.Schema) != string(operator.DigestJSONSchema) {
		t.Fatalf("production ResponseFormat = %+v", rf)
	}
	repair := f.Requests()[1]
	if len(repair.Messages) != 2 {
		t.Fatalf("repair messages = %d; want user+fix", len(repair.Messages))
	}
	joined := ""
	for _, m := range repair.Messages {
		joined += m.Text
	}
	if strings.Contains(joined, canary) {
		t.Fatal("canary secret from invalid reply appeared in repair request")
	}
	if !strings.Contains(joined, "Previous reply:") {
		t.Fatalf("repair turn missing quoted previous reply: %q", joined)
	}
	var convID string
	var n int
	if err := e.s.Pool().QueryRow(context.Background(),
		`SELECT conversation_id::text, count(*) FROM ai_evidence WHERE org_id = $1 GROUP BY conversation_id`,
		e.org.ID,
	).Scan(&convID, &n); err != nil {
		t.Fatalf("ai_evidence for digest conversation: %v", err)
	}
	if convID == "" || n != 2 {
		t.Fatalf("stored evidence rows = %d for conversation %q; want 2", n, convID)
	}
}

func TestRunDigestInvalidTwiceUsesRule(t *testing.T) {
	e := newEnv(t)
	f := &provider.Fake{IsLocal: true, Responses: []provider.Response{
		{Text: `not json`, Usage: provider.Usage{InputTokens: 1, OutputTokens: 1}},
		{Text: `still not json`, Usage: provider.Usage{InputTokens: 1, OutputTokens: 1}},
	}}
	d, err := operator.RunDigestForTest(e.svc(f), context.Background(), e.org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d.UsedAI || d.Reason != "digest unavailable: invalid model output" {
		t.Fatalf("digest = %+v", d)
	}
	if n := len(f.Requests()); n != 2 {
		t.Fatalf("requests = %d; want 2", n)
	}
}

func TestRunDigestCapCheckedOnRepair(t *testing.T) {
	e := newEnv(t)
	e.settings(true, "report", 80) // first call records 100 tokens → second gate hits cap
	f := &provider.Fake{IsLocal: true, Script: func(n int, _ provider.Request) (provider.Response, error) {
		if n == 0 {
			return provider.Response{Text: `not json`, Usage: provider.Usage{InputTokens: 50, OutputTokens: 50}}, nil
		}
		t.Fatal("second request should not run after cap")
		return provider.Response{}, nil
	}}
	d, err := operator.RunDigestForTest(e.svc(f), context.Background(), e.org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d.UsedAI || d.Reason != "daily usage cap reached" {
		t.Fatalf("digest = %+v", d)
	}
	if n := len(f.Requests()); n != 1 {
		t.Fatalf("requests = %d; want 1", n)
	}
}
