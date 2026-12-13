//go:build e2e_operator

package operator_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// TestDigestsE2E covers H10: a Digest with meta.sections reaches web chat, and
// with the digest switch off no Digest is posted while a rule Alert still fires.
func TestDigestsE2E(t *testing.T) {
	// Do not set HAETAE_DIGEST_NOW until after seeding: an early quiet run is
	// cached for five minutes and would hide the seeded attention data.
	h := startHarness(t)
	h.setOperator(true, "report", bigCap)

	t.Run("digest_with_sections", func(t *testing.T) { testDigestWithSections(t, h) })
	t.Run("digest_off_alert_still_fires", func(t *testing.T) { testDigestOffAlertStillFires(t, h) })
}

func testDigestWithSections(t *testing.T, h *harness) {
	_, dockerID := h.runContainer("noisy", "busybox:1.37", "sh", "-c",
		`i=0; while true; do echo "ERROR digest-noise-$i connection refused"; i=$((i+1)); sleep 0.2; done`)
	h.waitContainerState(dockerID, "running", 60*time.Second)

	waitFor(t, 90*time.Second, "container visible to API", func() bool {
		return h.containerState(dockerID) == "running"
	})
	cid := h.apiContainerID(dockerID)
	if cid == "" {
		t.Fatal("container id not reported by API")
	}

	orgID, hostUUID := h.orgAndHost()
	h.seedDigestAttention(orgID, hostUUID, cid)
	h.clearDigestRuns()
	// since must precede restart: the scheduler ticks as soon as the server
	// starts, so a Digest posted during restartServer would otherwise be skipped.
	since := time.Now()
	// Fresh process clears the digester cache; DIGEST_NOW forces the next tick.
	h.restartServer("HAETAE_DIGEST_NOW=1")

	msg, d := h.waitChat(since, func(m chatMsg) bool {
		return m.Kind == "digest" && m.Meta != nil && len(m.Meta.Sections) >= 1
	}, 90*time.Second)
	measure(t, "digest_posted_after_seed", d)
	if msg.Meta == nil || msg.Meta.Title != "Daily digest" {
		t.Fatalf("meta title: %+v", msg.Meta)
	}
	var hasLog, hasSec bool
	for _, sec := range msg.Meta.Sections {
		if strings.Contains(sec.Title, "Log summary") && len(sec.Lines) > 0 {
			hasLog = true
		}
		if strings.Contains(strings.ToLower(sec.Title), "security") && len(sec.Lines) > 0 {
			hasSec = true
		}
	}
	if !hasLog || !hasSec {
		t.Fatalf("want log and security sections, got %+v body=%q", msg.Meta.Sections, msg.Body)
	}
	t.Logf("MEASURE digest sections=%d body_len=%d", len(msg.Meta.Sections), len(msg.Body))
}

func testDigestOffAlertStillFires(t *testing.T, h *harness) {
	// Phase 1 may already have posted today's Digest (idempotency key
	// digest:<org>:<date>). Clear that claim and chat row so a bypass of the
	// switch would create a new digest_runs row and call the provider.
	h.clearDigestArtifacts()
	orgID, hostUUID := h.orgAndHost()
	h.seedDigestAttention(orgID, hostUUID, "off-"+shortID())
	h.setOperatorDigest(true, "report", bigCap, false)

	beforeProv := h.prov.count()
	// Fresh process clears the digester cache; DIGEST_NOW would force a post if
	// the switch were ignored.
	h.restartServer("HAETAE_DIGEST_NOW=1")
	restarted := time.Now()

	// Poll until one TickInterval has passed after restart. Fail early if a
	// claim, Digest chat row, or provider call appears (switch bypassed).
	waitFor(t, 45*time.Second, "digest still suppressed while switch off", func() bool {
		if n := h.countDigestRuns(); n != 0 {
			t.Fatalf("digest_runs claimed while switch off: %d", n)
		}
		if n := h.countDigestChat(); n != 0 {
			t.Fatalf("digest chat row while switch off: %d", n)
		}
		if c := h.prov.count(); c != beforeProv {
			t.Fatalf("provider calls rose while digests off: before=%d after=%d", beforeProv, c)
		}
		return time.Since(restarted) >= 35*time.Second
	})
	if h.countDigestRuns() != 0 || h.countDigestChat() != 0 || h.prov.count() != beforeProv {
		t.Fatalf("digest leaked while switch off: runs=%d chat=%d prov=%d→%d",
			h.countDigestRuns(), h.countDigestChat(), beforeProv, h.prov.count())
	}

	start := time.Now()
	_, _ = h.runContainer("crashloop-dig", "--restart", "always", "busybox:1.37", "sh", "-c", "exit 1")
	waitFor(t, 90*time.Second, "crash_loop alert with digests off", func() bool {
		var out struct {
			Alerts []map[string]any `json:"alerts"`
		}
		status, _ := h.api(h.admin, "GET", "/api/alerts?state=firing", nil, &out)
		if status != 200 {
			return false
		}
		for _, a := range out.Alerts {
			if a["rule"] == "crash_loop" && a["hostId"] == h.hostID {
				return true
			}
		}
		return false
	})
	_, msgAfter := h.waitChat(start, func(m chatMsg) bool {
		return m.Kind == "incident" && strings.Contains(strings.ToLower(m.Body), "restart")
	}, 60*time.Second)
	measure(t, "digest_off_alert_incident", msgAfter)
	t.Logf("MEASURE digest_off digests=%d alert_ok=true", h.countDigestChat())

	// S9: with digests off and the AI on, the rule Briefing still posts.
	assertForcedBriefing(t, h, true, "report")
	// And with the AI off too.
	assertForcedBriefing(t, h, false, "report")
}

// assertForcedBriefing clears prior Briefings, sets operator settings (digest
// switch stays off), forces a tick with HAETAE_BRIEFING_NOW, and checks length.
func assertForcedBriefing(t *testing.T, h *harness, aiEnabled bool, autonomy string) {
	t.Helper()
	h.clearBriefings()
	h.setOperatorDigest(aiEnabled, autonomy, bigCap, false)
	since := time.Now()
	h.restartServer("HAETAE_BRIEFING_NOW=1")
	msg, d := h.waitChat(since, func(m chatMsg) bool {
		return m.Kind == "briefing"
	}, 60*time.Second)
	measure(t, "digest_off_briefing_ai_"+boolTag(aiEnabled), d)
	lines := nonEmptyLines(msg.Body)
	if len(lines) > 3 {
		t.Fatalf("briefing (aiEnabled=%v) lines=%d want <=3: %q", aiEnabled, len(lines), msg.Body)
	}
	if len(msg.Body) > 300 {
		t.Fatalf("briefing (aiEnabled=%v) chars=%d want <=300", aiEnabled, len(msg.Body))
	}
	t.Logf("MEASURE digest_off briefing aiEnabled=%v lines=%d chars=%d", aiEnabled, len(lines), len(msg.Body))
}

func boolTag(v bool) string {
	if v {
		return "on"
	}
	return "off"
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	return out
}

func (h *harness) orgAndHost() (orgID, hostID uuid.UUID) {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var oid, hid uuid.UUID
	err := h.pool.QueryRow(ctx, `SELECT org_id, id FROM hosts WHERE id = $1::uuid`, h.hostID).Scan(&oid, &hid)
	if err != nil {
		h.t.Fatalf("orgAndHost: %v", err)
	}
	return oid, hid
}

// seedDigestAttention inserts a new error log pattern and a failed scan so both
// digests need attention (avoids waiting on agent log/scan pipelines).
func (h *harness) seedDigestAttention(orgID, hostID uuid.UUID, containerID string) {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	now := time.Now().UTC()
	tmpl := "digest-e2e-" + shortID()
	_, err := h.pool.Exec(ctx, `
		INSERT INTO log_templates (org_id, host_id, template_id, level, template, sample, occurrences, windows, first_seen, last_seen)
		VALUES ($1, $2, $3, 5, $4, $4, 3, 1, $5, $5)
		ON CONFLICT (host_id, template_id) DO UPDATE SET
			level = EXCLUDED.level, last_seen = EXCLUDED.last_seen, first_seen = LEAST(log_templates.first_seen, EXCLUDED.first_seen)`,
		orgID, hostID, tmpl, "ERROR connection refused", now)
	if err != nil {
		h.t.Fatalf("seed log_templates: %v", err)
	}
	_, err = h.pool.Exec(ctx, `
		INSERT INTO log_events (org_id, host_id, container_id, template_id, level, sample, count, first_ts, last_ts)
		VALUES ($1, $2, $3, $4, 5, $5, 12, $6, $6)`,
		orgID, hostID, containerID, tmpl, "ERROR connection refused", now)
	if err != nil {
		h.t.Fatalf("seed log_events: %v", err)
	}
	_, err = h.pool.Exec(ctx, `
		INSERT INTO scans (org_id, host_id, container_id, image, image_id, trigger, status, error, started_at, finished_at)
		VALUES ($1, $2, $3, 'busybox:1.37', 'sha256:digest-e2e', 'daily', 'failed', 'seeded for digest e2e', $4, $4)`,
		orgID, hostID, containerID, now)
	if err != nil {
		h.t.Fatalf("seed scan: %v", err)
	}
}

// apiContainerID returns the container id string the API uses for dockerID.
func (h *harness) apiContainerID(dockerID string) string {
	var out struct {
		Containers []map[string]any `json:"containers"`
	}
	if status, _ := h.api(h.admin, "GET", "/api/hosts/"+h.hostID+"/containers", nil, &out); status != 200 {
		return ""
	}
	for _, c := range out.Containers {
		cid, _ := c["containerId"].(string)
		if cid == "" {
			cid, _ = c["id"].(string)
		}
		if cid != "" && (strings.HasPrefix(dockerID, cid) || strings.HasPrefix(cid, dockerID)) {
			return cid
		}
	}
	return ""
}

func (h *harness) clearDigestRuns() {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := h.pool.Exec(ctx, `DELETE FROM digest_runs`); err != nil {
		h.t.Fatalf("clear digest_runs: %v", err)
	}
}

// clearDigestArtifacts removes Digest chat rows and digest_runs so a later
// forced tick can prove the switch (idempotency would otherwise hide a bypass).
func (h *harness) clearDigestArtifacts() {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := h.pool.Exec(ctx, `DELETE FROM chat_messages WHERE kind = 'digest'`); err != nil {
		h.t.Fatalf("clear digest chat: %v", err)
	}
	if _, err := h.pool.Exec(ctx, `DELETE FROM digest_runs`); err != nil {
		h.t.Fatalf("clear digest_runs: %v", err)
	}
}

func (h *harness) countDigestRuns() int {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var n int
	if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM digest_runs`).Scan(&n); err != nil {
		h.t.Fatalf("count digest_runs: %v", err)
	}
	return n
}

func (h *harness) countDigestChat() int {
	h.t.Helper()
	var n int
	for _, m := range h.listChat() {
		if m.Kind == "digest" {
			n++
		}
	}
	return n
}

func (h *harness) clearBriefings() {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := h.pool.Exec(ctx, `DELETE FROM briefings`); err != nil {
		h.t.Fatalf("clear briefings: %v", err)
	}
	if _, err := h.pool.Exec(ctx, `DELETE FROM chat_messages WHERE kind = 'briefing'`); err != nil {
		h.t.Fatalf("clear briefing chat: %v", err)
	}
}
