package gateway

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/audit"
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
	"github.com/alexseymer/haetae/internal/store"
)

func TestHostInfoClipsOnRuneBoundary(t *testing.T) {
	long := strings.Repeat("a", maxInfoLen-1) + "ü" + "tail" // "ü" straddles the limit
	got := hostInfo(&agentv1.HostInfo{Hostname: long, Os: "Debian"})
	if !utf8.ValidString(got.Hostname) {
		t.Fatalf("clipped hostname is not valid UTF-8: %q", got.Hostname[len(got.Hostname)-4:])
	}
	if len(got.Hostname) > maxInfoLen {
		t.Fatalf("clipped hostname has %d bytes, want <= %d", len(got.Hostname), maxInfoLen)
	}
	if got.OS != "Debian" {
		t.Fatalf("short field changed: %q", got.OS)
	}
}

func TestHeartbeatBounds(t *testing.T) {
	for in, want := range map[time.Duration]time.Duration{
		0:                      10 * time.Second,
		500 * time.Millisecond: time.Second,
		2 * time.Hour:          time.Hour,
		5 * time.Second:        5 * time.Second,
	} {
		if got := (Config{Heartbeat: in}).withDefaults().Heartbeat; got != want {
			t.Errorf("Heartbeat %s -> %s, want %s", in, got, want)
		}
	}
}

func TestSampleTimeWindow(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		ts   time.Time
		want bool
	}{
		{now, true},
		{now.Add(-30 * time.Minute), true},
		{now.Add(-2 * time.Hour), false},
		{now.Add(time.Minute), true},
		{now.Add(10 * time.Minute), false},
		{time.UnixMilli(0), false},
	} {
		if got := sampleTimeOK(tc.ts, now); got != tc.want {
			t.Errorf("sampleTimeOK(%s) = %v, want %v", now.Sub(tc.ts), got, tc.want)
		}
	}
}

// modeStore records audit rows; every other Store method panics.
type modeStore struct {
	Store
	rows []store.AuditLog
}

func (m *modeStore) InsertAuditLog(_ context.Context, e store.AuditLog) (store.AuditLog, error) {
	m.rows = append(m.rows, e)
	return e, nil
}

func TestRecordModeChange(t *testing.T) {
	host := store.Host{ID: uuid.New(), OrgID: uuid.New(), Name: "node-1"}
	cases := []struct {
		name     string
		from, to string
		want     int
	}{
		{"first report is not a change", "", "observe", 0},
		{"same mode is not a change", "deploy", "deploy", 0},
		{"empty report is not a change", "deploy", "", 0},
		{"observe to deploy is audited", "observe", "deploy", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ms := &modeStore{}
			g := &Gateway{store: ms, log: slog.New(slog.DiscardHandler)}
			g.recordModeChange(context.Background(), host, tc.from, tc.to)
			if len(ms.rows) != tc.want {
				t.Fatalf("audit rows = %d, want %d", len(ms.rows), tc.want)
			}
		})
	}

	ms := &modeStore{}
	g := &Gateway{store: ms, log: slog.New(slog.DiscardHandler)}
	g.recordModeChange(context.Background(), host, "observe", "deploy")
	if len(ms.rows) != 1 {
		t.Fatalf("audit rows = %d, want 1", len(ms.rows))
	}
	row := ms.rows[0]
	if row.OrgID != host.OrgID || row.ActorKind != audit.ActorSystem || row.Trigger != audit.TriggerAuto ||
		row.ActionKind != audit.ActionHostModeChange || row.Target != "node-1" || row.Result != "ok" {
		t.Fatalf("audit row = %+v", row)
	}
	var detail map[string]string
	if err := json.Unmarshal(row.Detail, &detail); err != nil {
		t.Fatal(err)
	}
	if detail["from"] != "observe" || detail["to"] != "deploy" {
		t.Fatalf("detail = %v", detail)
	}
}

func TestValidMode(t *testing.T) {
	for in, want := range map[string]string{"observe": "observe", "restart": "restart", "deploy": "deploy", "": "", "root": "", "Deploy": ""} {
		if got := validMode(in); got != want {
			t.Fatalf("validMode(%q) = %q, want %q", in, got, want)
		}
	}
}
