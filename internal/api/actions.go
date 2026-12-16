package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/audit"
	"github.com/alexseymer/haetae/internal/deploys"
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
	"github.com/alexseymer/haetae/internal/operator"
	"github.com/alexseymer/haetae/internal/store"
)

func (a *API) registerRestart(mux *http.ServeMux) {
	a.route(mux, "POST /api/hosts/{id}/containers/{cid}/restart", a.authenticate(http.HandlerFunc(a.handleRestart)))
}

// handleRestart restarts one container for an administrator or a token with
// scope restart. The operator's "exited, restarting or unhealthy" condition
// does not apply: a person may restart a healthy container. The default
// ingress name is refused here; a renamed ingress and the agent's own
// container are the agent's to refuse.
func (a *API) handleRestart(w http.ResponseWriter, r *http.Request) {
	st, p := a.scoped(r)
	hostID, ok := parseHostID(w, r.PathValue("id"))
	if !ok {
		return
	}
	host, ok := a.requireHost(w, r, st, p.OrgID, hostID)
	if !ok {
		return
	}
	cid := r.PathValue("cid")
	if cid == "" || len(cid) > 128 {
		writeError(w, http.StatusBadRequest, "invalid container id")
		return
	}
	ct, err := st.ContainerByID(r.Context(), p.OrgID, cid)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		a.log.Error("restart container lookup", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	if ct.HostID != host.ID {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if reason := operator.RefuseRestartTarget(ct.Name); reason != "" {
		a.auditRestart(r.Context(), st, p, host, ct, reason, uuid.Nil)
		writeError(w, http.StatusConflict, reason)
		return
	}

	var in struct{}
	if r.ContentLength != 0 {
		if !decodeJSON(w, r, &in) {
			return
		}
	}

	sender := a.commandSender()
	if sender == nil || !sender.Connected(host.ID) {
		a.auditRestart(r.Context(), st, p, host, ct, "failed: host not connected", uuid.Nil)
		writeError(w, http.StatusServiceUnavailable, "host not connected")
		return
	}

	actor := p.UserID
	askedAt := a.now()
	row := store.AIAction{
		OrgID:       p.OrgID,
		HostID:      &host.ID,
		ContainerID: ct.ContainerID,
		Kind:        operator.ActionRestartContainer,
		Level:       restartRecordLevel(r.Context(), st, p.OrgID),
		Origin:      store.ActionOriginAPI,
		Outcome:     store.ActionSent,
		ApprovedBy:  &actor,
		ApprovedAt:  &askedAt,
	}

	stored, allowed, err := st.InsertRestartActionWithinLimit(r.Context(), p.OrgID, row, operator.RestartWindow, operator.MaxRestartsPerHour)
	if errors.Is(err, store.ErrRestartCount) {
		a.log.Error("restart count", "err", err)
		a.auditRestart(r.Context(), st, p, host, ct, "failed: restart limit could not be checked", uuid.Nil)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	if err != nil {
		a.log.Error("record restart", "err", err)
		a.auditRestart(r.Context(), st, p, host, ct, "failed: could not record the action", uuid.Nil)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	if !allowed {
		a.auditRestart(r.Context(), st, p, host, ct, "refused: restart limit reached", uuid.Nil)
		writeError(w, http.StatusTooManyRequests, "restart limit reached")
		return
	}

	sendCtx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	// Re-read the credential immediately before the command leaves (ADR 0004).
	recheck := a.recheckToken
	if a.restartRecheck != nil {
		recheck = a.restartRecheck
	}
	if err := recheck(sendCtx, p); err != nil {
		switch {
		case errors.Is(err, errSessionNoLongerValid):
			a.finishRestart(sendCtx, st, p.OrgID, stored.ID, store.ActionRefused, "session no longer valid")
			a.auditRestart(r.Context(), st, p, host, ct, "refused: session no longer valid", stored.ID)
			writeError(w, http.StatusUnauthorized, "session no longer valid")
		case errors.Is(err, store.ErrNotFound):
			a.finishRestart(sendCtx, st, p.OrgID, stored.ID, store.ActionRefused, "invalid API token")
			a.auditRestart(r.Context(), st, p, host, ct, "refused: invalid API token", stored.ID)
			writeError(w, http.StatusUnauthorized, "invalid API token")
		default:
			a.log.Error("recheck restart credential", "err", err)
			a.finishRestart(sendCtx, st, p.OrgID, stored.ID, store.ActionFailed, "creator could not be rechecked")
			a.auditRestart(r.Context(), st, p, host, ct, "failed: creator could not be rechecked", stored.ID)
			writeError(w, http.StatusServiceUnavailable, "try again")
		}
		return
	}
	res, err := sender.Send(sendCtx, host.ID, &agentv1.Command{
		Id:            uuid.NewString(),
		Authorization: agentv1.Authorization_AUTHORIZATION_USER,
		Kind: &agentv1.Command_RestartContainer{
			RestartContainer: &agentv1.RestartContainer{ContainerId: ct.ContainerID},
		},
	})

	outcome, detail, auditResult := store.ActionSucceeded, "", "ok"
	status, clientMsg := http.StatusOK, ""
	switch {
	case errors.Is(err, deploys.ErrNotDelivered):
		outcome, detail = store.ActionFailed, "host not connected"
		auditResult = "failed: host not connected"
		status, clientMsg = http.StatusServiceUnavailable, "host not connected"
	case err != nil:
		a.log.Error("send restart", "err", err)
		outcome, detail = store.ActionFailed, "send failed"
		auditResult = "failed: send failed"
		status, clientMsg = http.StatusServiceUnavailable, "try again"
	case res == nil:
		outcome, detail = store.ActionFailed, "no result from the host"
		auditResult = "failed: no result from the host"
		status, clientMsg = http.StatusServiceUnavailable, "try again"
	case res.GetError() != "":
		msg := truncateBytes(res.GetError(), 300)
		outcome, detail = store.ActionFailed, msg
		auditResult = "failed: " + msg
		status, clientMsg = http.StatusConflict, msg
	}
	a.finishRestart(r.Context(), st, p.OrgID, stored.ID, outcome, detail)
	a.auditRestart(r.Context(), st, p, host, ct, auditResult, stored.ID)
	if status == http.StatusOK {
		writeJSON(w, http.StatusOK, map[string]string{"result": "ok"})
		return
	}
	writeError(w, status, clientMsg)
}

// restartRecordLevel stores the organisation's current autonomy on the row.
// It does not gate the restart: a person may restart at every level.
func restartRecordLevel(ctx context.Context, st *store.Store, orgID uuid.UUID) string {
	set, err := st.GetOperatorSettings(ctx, orgID)
	if err != nil {
		return store.DefaultAutonomy
	}
	switch set.Autonomy {
	case store.DefaultAutonomy, "suggest", "act":
		return set.Autonomy
	default:
		return store.DefaultAutonomy
	}
}

func (a *API) finishRestart(ctx context.Context, st *store.Store, org, id uuid.UUID, outcome, detail string) {
	uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := st.UpdateActionOutcome(uctx, org, id, outcome, detail); err != nil {
		a.log.Error("record restart outcome", "err", err)
	}
}

func (a *API) auditRestart(ctx context.Context, st *store.Store, p Principal, host store.Host, ct store.Container, result string, actionID uuid.UUID) {
	actor := p.UserID
	name := strings.TrimPrefix(ct.Name, "/")
	detail := map[string]any{
		"host_id":      host.ID.String(),
		"container_id": ct.ContainerID,
		"origin":       store.ActionOriginAPI,
	}
	if actionID != uuid.Nil {
		detail["action_id"] = actionID.String()
	}
	a.recordAudit(ctx, st, audit.Entry{
		OrgID:      p.OrgID,
		At:         a.now(),
		ActorKind:  audit.ActorUser,
		ActorID:    &actor,
		Trigger:    auditTrigger(p),
		ActionKind: audit.ActionRestart,
		Target:     host.Name + "/" + name,
		Result:     result,
		Detail:     detail,
	})
}

// truncateBytes cuts s to at most n bytes on a rune boundary.
func truncateBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return strings.ToValidUTF8(s, "")
}
