package operator

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// CallToolForTest runs one tool in a fresh conversation of the org and returns
// the JSON handed to the model and whether it succeeded.
func CallToolForTest(s *Service, org uuid.UUID, name, args string) (string, bool) {
	return s.callTool(context.Background(), &conv{id: uuid.New(), org: org}, name, json.RawMessage(args))
}

// RunDigestForTest drives runDigest with a fixed two-evidence logs fixture.
// Used by integration tests that exercise the store-backed Digest AI path.
func RunDigestForTest(s *Service, ctx context.Context, orgID uuid.UUID) (Digest, error) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	return s.runDigest(ctx, orgID, digestInput{
		kind: DigestLogs, title: "Log summary: test", from: now.Add(-time.Hour), to: now,
		system: "sys", task: "summarise",
		needsAttention: true,
		outs: []*toolOut{{
			kind: EvidenceLogs, trusted: true, title: "totals",
			data: map[string]any{"error_lines": 12},
		}, {
			kind: EvidenceLogs, trusted: false, title: "spike",
			data: map[string]any{"count": 36, "spike": true},
		}},
		lines: []ruleLine{{text: "12 error lines; top spike", ev: []int{0, 1}}},
	})
}
