package gateway

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/audit"
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
	"github.com/alexseymer/haetae/internal/store"
)

// updateEventStore records phase changes and audit rows. A terminal status
// other than unknown is not replaced. unknown yields to an agent terminal
// phase and not to a non-terminal one, matching store.ApplyUpdateEvent.
type updateEventStore struct {
	Store

	mu     sync.Mutex
	runs   map[uuid.UUID]store.UpdateRun
	audits []store.AuditLog
	calls  int
}

func (s *updateEventStore) ApplyUpdateEvent(_ context.Context, orgID, hostID, runID uuid.UUID, status, detail string) (store.UpdateRun, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	run, ok := s.runs[runID]
	if !ok || run.OrgID != orgID || run.HostID != hostID {
		return store.UpdateRun{}, false, store.ErrNotFound
	}
	if !updateEventApplies(run.Status, status) {
		return run, false, nil
	}
	run.Status = status
	run.Detail = detail
	s.runs[runID] = run
	return run, true, nil
}

// updateEventApplies matches store.ApplyUpdateEvent: unknown is a server
// guess and yields only to an agent-reported terminal phase.
func updateEventApplies(from, to string) bool {
	if from == store.UpdateUnknown {
		switch to {
		case store.UpdateHealthy, store.UpdateRolledBack, store.UpdateRollbackFailed, store.UpdateFailed, store.UpdateRefused:
			return true
		default:
			return false
		}
	}
	return !store.UpdateStatusTerminal(from)
}

func (s *updateEventStore) InsertAuditLog(_ context.Context, e store.AuditLog) (store.AuditLog, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.audits = append(s.audits, e)
	return e, nil
}

func TestUpdateEventHealthyAuditsAndUnknownIsIgnored(t *testing.T) {
	orgID, hostID := uuid.New(), uuid.New()
	runID := uuid.New()
	st := &updateEventStore{runs: map[uuid.UUID]store.UpdateRun{
		runID: {
			ID: runID, OrgID: orgID, HostID: hostID, ContainerID: "web",
			FromDigest: "sha256:from", ToDigest: "sha256:to", Status: store.UpdatePulling,
		},
	}}
	g := New(st, nil, Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s := newSession(hostID, func(error) {})
	s.orgID = orgID

	g.handleUpdateEvent(context.Background(), s, &agentv1.UpdateEvent{
		RunId: runID.String(), Phase: agentv1.UpdatePhase_UPDATE_PHASE_UNSPECIFIED, Detail: "no",
	})
	st.mu.Lock()
	if st.calls != 0 || len(st.audits) != 0 {
		t.Fatalf("unspecified phase stored calls=%d audits=%d", st.calls, len(st.audits))
	}
	st.mu.Unlock()

	g.handleUpdateEvent(context.Background(), s, &agentv1.UpdateEvent{
		RunId: uuid.New().String(), Phase: agentv1.UpdatePhase_UPDATE_PHASE_HEALTHY,
	})
	st.mu.Lock()
	if len(st.audits) != 0 || st.runs[runID].Status != store.UpdatePulling {
		t.Fatalf("unknown run changed state: %+v audits=%d", st.runs[runID], len(st.audits))
	}
	st.mu.Unlock()

	g.handleUpdateEvent(context.Background(), s, &agentv1.UpdateEvent{
		RunId: runID.String(), Phase: agentv1.UpdatePhase_UPDATE_PHASE_HEALTHY, Detail: "up",
	})
	st.mu.Lock()
	if st.runs[runID].Status != store.UpdateHealthy {
		t.Fatalf("status %s", st.runs[runID].Status)
	}
	if len(st.audits) != 1 {
		t.Fatalf("audits %d", len(st.audits))
	}
	row := st.audits[0]
	st.mu.Unlock()
	if row.ActorKind != audit.ActorSystem || row.Trigger != audit.TriggerAuto ||
		row.ActionKind != audit.ActionUpdateService || row.Result != store.UpdateHealthy {
		t.Fatalf("audit %+v", row)
	}
	if row.Target != "web" || row.OrgID != orgID {
		t.Fatalf("audit target %+v", row)
	}

	g.handleUpdateEvent(context.Background(), s, &agentv1.UpdateEvent{
		RunId: runID.String(), Phase: agentv1.UpdatePhase_UPDATE_PHASE_FAILED, Detail: "late",
	})
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.runs[runID].Status != store.UpdateHealthy || st.runs[runID].Detail != "up" {
		t.Fatalf("terminal overwritten: %+v", st.runs[runID])
	}
	if len(st.audits) != 1 {
		t.Fatalf("terminal event wrote another audit: %d", len(st.audits))
	}
}

func TestUpdateEventRollbackUsesRollbackAction(t *testing.T) {
	orgID, hostID := uuid.New(), uuid.New()
	runID := uuid.New()
	st := &updateEventStore{runs: map[uuid.UUID]store.UpdateRun{
		runID: {ID: runID, OrgID: orgID, HostID: hostID, ContainerID: "db", Status: store.UpdateRollingBack},
	}}
	g := New(st, nil, Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s := newSession(hostID, func(error) {})
	s.orgID = orgID
	g.handleUpdateEvent(context.Background(), s, &agentv1.UpdateEvent{
		RunId: runID.String(), Phase: agentv1.UpdatePhase_UPDATE_PHASE_ROLLED_BACK,
	})
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.audits) != 1 || st.audits[0].ActionKind != audit.ActionUpdateRollback || st.audits[0].Result != store.UpdateRolledBack {
		t.Fatalf("audit %+v", st.audits)
	}
}

func TestUpdateEventUnknownYieldsToRolledBack(t *testing.T) {
	orgID, hostID := uuid.New(), uuid.New()
	runID := uuid.New()
	st := &updateEventStore{
		runs: map[uuid.UUID]store.UpdateRun{
			runID: {ID: runID, OrgID: orgID, HostID: hostID, ContainerID: "web", Status: store.UpdateUnknown, Detail: "no terminal event"},
		},
		audits: []store.AuditLog{{
			OrgID: orgID, ActorKind: audit.ActorSystem, Trigger: audit.TriggerAuto,
			ActionKind: audit.ActionUpdateService, Target: "web", Result: store.UpdateUnknown,
		}},
	}
	g := New(st, nil, Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s := newSession(hostID, func(error) {})
	s.orgID = orgID

	g.handleUpdateEvent(context.Background(), s, &agentv1.UpdateEvent{
		RunId: runID.String(), Phase: agentv1.UpdatePhase_UPDATE_PHASE_PULLING, Detail: "still",
	})
	st.mu.Lock()
	if st.runs[runID].Status != store.UpdateUnknown || st.runs[runID].Detail != "no terminal event" || len(st.audits) != 1 {
		t.Fatalf("pulling replaced unknown: %+v audits=%d", st.runs[runID], len(st.audits))
	}
	st.mu.Unlock()

	g.handleUpdateEvent(context.Background(), s, &agentv1.UpdateEvent{
		RunId: runID.String(), Phase: agentv1.UpdatePhase_UPDATE_PHASE_ROLLED_BACK, Detail: "back",
	})
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.runs[runID].Status != store.UpdateRolledBack || st.runs[runID].Detail != "back" {
		t.Fatalf("status %+v", st.runs[runID])
	}
	if len(st.audits) != 2 {
		t.Fatalf("audits %d, want the unknown entry and the final one", len(st.audits))
	}
	final := st.audits[1]
	if final.ActionKind != audit.ActionUpdateRollback || final.Result != store.UpdateRolledBack || final.ActorKind != audit.ActorSystem {
		t.Fatalf("final audit %+v", final)
	}
}
