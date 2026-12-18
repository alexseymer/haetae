package gateway

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/audit"
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
	"github.com/alexseymer/haetae/internal/store"
)

func updatePhaseStatus(p agentv1.UpdatePhase) string {
	switch p {
	case agentv1.UpdatePhase_UPDATE_PHASE_PULLING:
		return store.UpdatePulling
	case agentv1.UpdatePhase_UPDATE_PHASE_STARTING:
		return store.UpdateStarting
	case agentv1.UpdatePhase_UPDATE_PHASE_HEALTHY:
		return store.UpdateHealthy
	case agentv1.UpdatePhase_UPDATE_PHASE_ROLLING_BACK:
		return store.UpdateRollingBack
	case agentv1.UpdatePhase_UPDATE_PHASE_ROLLED_BACK:
		return store.UpdateRolledBack
	case agentv1.UpdatePhase_UPDATE_PHASE_ROLLBACK_FAILED:
		return store.UpdateRollbackFailed
	case agentv1.UpdatePhase_UPDATE_PHASE_FAILED:
		return store.UpdateFailed
	case agentv1.UpdatePhase_UPDATE_PHASE_REFUSED:
		return store.UpdateRefused
	default:
		// UNSPECIFIED, and unknown, which the agent never sends.
		return ""
	}
}

func updateTerminalAction(status string) string {
	if status == store.UpdateRolledBack || status == store.UpdateRollbackFailed {
		return audit.ActionUpdateRollback
	}
	return audit.ActionUpdateService
}

func (g *Gateway) handleUpdateEvent(ctx context.Context, s *session, ev *agentv1.UpdateEvent) {
	if ev == nil || s == nil {
		return
	}
	if !s.eventLim.Allow() {
		s.droppedEvents.Add(1)
		return
	}
	status := updatePhaseStatus(ev.GetPhase())
	if status == "" {
		return
	}
	id, err := uuid.Parse(ev.GetRunId())
	if err != nil {
		g.log.Warn("ignoring update event with a bad run id", "host_id", s.hostID)
		return
	}
	run, applied, err := g.store.ApplyUpdateEvent(ctx, s.orgID, s.hostID, id, status, clipTo(ev.GetDetail(), store.MaxUpdateDetailBytes))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			g.log.Warn("ignoring update event for unknown run", "host_id", s.hostID, "run_id", id)
			return
		}
		g.log.Warn("apply update event", "host_id", s.hostID, "run_id", id, "err", err)
		return
	}
	if !applied || !store.UpdateStatusTerminal(run.Status) {
		return
	}
	g.auditUpdateTerminal(ctx, run)
}

func (g *Gateway) auditUpdateTerminal(ctx context.Context, run store.UpdateRun) {
	if err := audit.Record(ctx, g.store, audit.Entry{
		OrgID: run.OrgID, At: time.Now(), ActorKind: audit.ActorSystem,
		Trigger: audit.TriggerAuto, ActionKind: updateTerminalAction(run.Status),
		Target: run.ContainerID, Result: run.Status,
		Detail: map[string]any{
			"run_id":       run.ID.String(),
			"host_id":      run.HostID.String(),
			"container_id": run.ContainerID,
			"from_digest":  run.FromDigest,
			"to_digest":    run.ToDigest,
		},
	}); err != nil {
		g.log.Error("audit: record update", "err", err, "run_id", run.ID)
	}
}
