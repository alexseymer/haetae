package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/audit"
	"github.com/alexseymer/haetae/internal/deploys"
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/updates"
)

func (a *API) registerUpdates(mux *http.ServeMux) {
	a.route(mux, "POST /api/hosts/{id}/containers/{cid}/update", a.authenticate(http.HandlerFunc(a.handleStartUpdate)))
	a.route(mux, "GET /api/hosts/{id}/update-runs", a.authenticate(http.HandlerFunc(a.handleListUpdateRuns)))
}

// updateRequest is the optional body of POST .../update.
// critical asks an update token to start an eligible_critical_fix candidate.
// runId is the idempotency key: the same id does not start a second update.
type updateRequest struct {
	Critical bool   `json:"critical"`
	RunID    string `json:"runId"`
}

type updateRunJSON struct {
	ID          string `json:"id"`
	ContainerID string `json:"containerId"`
	Project     string `json:"project"`
	ImageRef    string `json:"imageRef"`
	FromDigest  string `json:"fromDigest"`
	ToDigest    string `json:"toDigest"`
	Status      string `json:"status"`
	Detail      string `json:"detail"`
	Trigger     string `json:"trigger"`
	CreatedAt   string `json:"createdAt"`
	UpdatedAt   string `json:"updatedAt"`
}

func (a *API) handleStartUpdate(w http.ResponseWriter, r *http.Request) {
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
		a.log.Error("update container lookup", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	if ct.HostID != host.ID {
		writeError(w, http.StatusNotFound, "not found")
		return
	}

	var in updateRequest
	if r.ContentLength != 0 {
		if !decodeJSON(w, r, &in) {
			return
		}
	}
	var wantID uuid.UUID
	if in.RunID != "" {
		id, err := uuid.Parse(in.RunID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid run id")
			return
		}
		wantID = id
		existing, err := st.GetUpdateRun(r.Context(), p.OrgID, wantID)
		if err == nil {
			if existing.HostID != host.ID || existing.ContainerID != ct.ContainerID {
				a.auditUpdate(r.Context(), st, p, host, ct, "refused", existing, "run id already used")
				writeError(w, http.StatusConflict, "run id already used")
				return
			}
			writeJSON(w, http.StatusAccepted, map[string]string{"runId": existing.ID.String()})
			return
		}
		if !errors.Is(err, store.ErrNotFound) {
			a.log.Error("get update run", "err", err)
			writeError(w, http.StatusServiceUnavailable, "try again")
			return
		}
	}

	img, err := st.GetImageUpdate(r.Context(), p.OrgID, host.ID, ct.ContainerID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			a.auditUpdate(r.Context(), st, p, host, ct, "refused", store.UpdateRun{}, "no update available")
			writeError(w, http.StatusConflict, "no update available")
			return
		}
		a.log.Error("get image update", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	allowed := img.Decision == updates.DecisionEligible || (img.Decision == updates.DecisionEligibleCriticalFix && criticalFixAllowed(p, in.Critical))
	if !allowed || img.CandidateDigest == "" {
		a.auditUpdate(r.Context(), st, p, host, ct, "refused", digestRun(img), "no update available")
		writeError(w, http.StatusConflict, "no update available")
		return
	}
	if host.Info.Mode != "deploy" {
		a.auditUpdate(r.Context(), st, p, host, ct, "refused", digestRun(img), "host is not in deploy mode")
		writeError(w, http.StatusConflict, "host is not in deploy mode")
		return
	}

	active, err := st.NonTerminalUpdateRun(r.Context(), p.OrgID, host.ID, ct.ContainerID, ct.Stack)
	if err == nil && (wantID == uuid.Nil || active.ID != wantID) {
		a.auditUpdate(r.Context(), st, p, host, ct, "refused", active, "an update is already running")
		writeError(w, http.StatusConflict, "an update is already running")
		return
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		a.log.Error("lookup active update", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}

	actor := p.UserID
	trigger := store.UpdateTriggerUI
	if p.TokenID != uuid.Nil {
		trigger = store.UpdateTriggerAPI
	}
	run, created, err := st.CreateUpdateRun(r.Context(), store.UpdateRun{
		ID: wantID, OrgID: p.OrgID, HostID: host.ID, ContainerID: ct.ContainerID,
		Project:  ct.Stack,
		ImageRef: img.Image, FromDigest: img.RunningDigest, ToDigest: img.CandidateDigest,
		StartedBy: &actor, Trigger: trigger,
	})
	if errors.Is(err, store.ErrActiveUpdate) {
		a.auditUpdate(r.Context(), st, p, host, ct, "refused", digestRun(img), "an update is already running")
		writeError(w, http.StatusConflict, "an update is already running")
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		// The id exists in another organisation, which this session cannot read.
		writeError(w, http.StatusConflict, "run id already used")
		return
	}
	if err != nil {
		a.log.Error("create update run", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	if !created {
		if run.HostID != host.ID || run.ContainerID != ct.ContainerID {
			a.auditUpdate(r.Context(), st, p, host, ct, "refused", run, "run id already used")
			writeError(w, http.StatusConflict, "run id already used")
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]string{"runId": run.ID.String()})
		return
	}

	sendCtx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := a.recheckToken(sendCtx, p); err != nil {
		switch {
		case errors.Is(err, errSessionNoLongerValid):
			a.finishUpdate(sendCtx, st, p.OrgID, host.ID, run.ID, store.UpdateRefused, "session no longer valid")
			a.auditUpdate(r.Context(), st, p, host, ct, "refused", run, "session no longer valid")
			writeError(w, http.StatusUnauthorized, "session no longer valid")
		case errors.Is(err, store.ErrNotFound):
			a.finishUpdate(sendCtx, st, p.OrgID, host.ID, run.ID, store.UpdateRefused, "invalid API token")
			a.auditUpdate(r.Context(), st, p, host, ct, "refused", run, "invalid API token")
			writeError(w, http.StatusUnauthorized, "invalid API token")
		default:
			a.log.Error("recheck update credential", "err", err)
			a.finishUpdate(sendCtx, st, p.OrgID, host.ID, run.ID, store.UpdateFailed, "creator could not be rechecked")
			a.auditUpdate(r.Context(), st, p, host, ct, "failed", run, "creator could not be rechecked")
			writeError(w, http.StatusServiceUnavailable, "try again")
		}
		return
	}

	sender := a.commandSender()
	if sender == nil || !sender.Connected(host.ID) {
		a.finishUpdate(sendCtx, st, p.OrgID, host.ID, run.ID, store.UpdateFailed, "host not connected")
		a.auditUpdate(r.Context(), st, p, host, ct, "failed", run, "host not connected")
		writeError(w, http.StatusServiceUnavailable, "host not connected")
		return
	}
	res, err := sender.Send(sendCtx, host.ID, &agentv1.Command{
		Id:            uuid.NewString(),
		Authorization: agentv1.Authorization_AUTHORIZATION_USER,
		Kind: &agentv1.Command_UpdateService{
			UpdateService: &agentv1.UpdateService{
				RunId:           run.ID.String(),
				ContainerId:     ct.ContainerID,
				ImageRef:        img.Image,
				RunningDigest:   img.RunningDigest,
				CandidateDigest: img.CandidateDigest,
				HealthSeconds:   0,
			},
		},
	})
	switch {
	case errors.Is(err, deploys.ErrNotDelivered):
		a.finishUpdate(r.Context(), st, p.OrgID, host.ID, run.ID, store.UpdateFailed, "host not connected")
		a.auditUpdate(r.Context(), st, p, host, ct, "failed", run, "host not connected")
		writeError(w, http.StatusServiceUnavailable, "host not connected")
	case err != nil:
		// The command may already be in the outbox. Leave the run pending.
		a.log.Error("send update", "err", err, "run_id", run.ID)
		a.auditUpdate(r.Context(), st, p, host, ct, "started", run, "")
		writeJSON(w, http.StatusAccepted, map[string]string{"runId": run.ID.String()})
	case res != nil && res.GetError() != "":
		msg := truncateBytes(res.GetError(), 300)
		// The UpdateEvent is authoritative. Only a refusal from before any
		// update logic, or an unimplemented command, is never followed by an
		// event; every other error stays pending so the event can settle it.
		if status, result, ok := terminalUpdateResult(res.GetError()); ok {
			a.finishUpdate(r.Context(), st, p.OrgID, host.ID, run.ID, status, msg)
			a.auditUpdate(r.Context(), st, p, host, ct, result, run, msg)
		} else {
			a.auditUpdate(r.Context(), st, p, host, ct, "started", run, "")
		}
		writeError(w, http.StatusConflict, msg)
	default:
		a.auditUpdate(r.Context(), st, p, host, ct, "started", run, "")
		writeJSON(w, http.StatusAccepted, map[string]string{"runId": run.ID.String()})
	}
}

func (a *API) handleListUpdateRuns(w http.ResponseWriter, r *http.Request) {
	st, p := a.scoped(r)
	hostID, ok := parseHostID(w, r.PathValue("id"))
	if !ok {
		return
	}
	host, ok := a.requireHost(w, r, st, p.OrgID, hostID)
	if !ok {
		return
	}
	// Reading changes nothing: a read token reads and nothing more (ADR 0004).
	// A run with no terminal event is set to unknown by the maintenance loop.
	runs, err := st.ListUpdateRuns(r.Context(), p.OrgID, host.ID, updateRunLimit(r))
	if err != nil {
		a.log.Error("list update runs", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	out := make([]updateRunJSON, 0, len(runs))
	for _, run := range runs {
		out = append(out, updateRunJSON{
			ID: run.ID.String(), ContainerID: run.ContainerID, Project: run.Project, ImageRef: run.ImageRef,
			FromDigest: run.FromDigest, ToDigest: run.ToDigest, Status: run.Status,
			Detail: run.Detail, Trigger: run.Trigger,
			CreatedAt: rfc3339(run.CreatedAt), UpdatedAt: rfc3339(run.UpdatedAt),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": out})
}

// criticalFixAllowed is an administrator session, or an update (or admin)
// token that asked explicitly with {"critical": true}.
func criticalFixAllowed(p Principal, critical bool) bool {
	if p.TokenID != uuid.Nil {
		return critical && (p.Scope == "update" || p.Scope == "admin")
	}
	return p.Role == "admin"
}

// terminalUpdateResult is a command error that will not be followed by an
// UpdateEvent: the agent refused before it ran any update logic, or the
// command is not implemented. Text that starts with "refused" is a policy
// refusal; "unsupported command" is exact.
func terminalUpdateResult(errText string) (status, result string, ok bool) {
	switch {
	case strings.HasPrefix(errText, "refused"):
		return store.UpdateRefused, "refused", true
	case errText == "unsupported command":
		return store.UpdateFailed, "failed", true
	default:
		return "", "", false
	}
}

func digestRun(img store.ImageUpdate) store.UpdateRun {
	return store.UpdateRun{FromDigest: img.RunningDigest, ToDigest: img.CandidateDigest}
}

func (a *API) finishUpdate(ctx context.Context, st *store.Store, org, host, id uuid.UUID, status, detail string) {
	uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, _, err := st.ApplyUpdateEvent(uctx, org, host, id, status, detail); err != nil {
		a.log.Error("record update outcome", "err", err, "run_id", id)
	}
}

func (a *API) auditUpdate(ctx context.Context, st *store.Store, p Principal, host store.Host, ct store.Container, result string, run store.UpdateRun, reason string) {
	actor := p.UserID
	name := strings.TrimPrefix(ct.Name, "/")
	if name == "" {
		name = ct.ContainerID
	}
	detail := map[string]any{
		"host_id":      host.ID.String(),
		"container_id": ct.ContainerID,
	}
	if run.ID != uuid.Nil {
		detail["run_id"] = run.ID.String()
	}
	if run.FromDigest != "" {
		detail["from_digest"] = run.FromDigest
	}
	if run.ToDigest != "" {
		detail["to_digest"] = run.ToDigest
	}
	if reason != "" {
		detail["reason"] = truncateBytes(reason, 300)
	}
	a.recordAudit(ctx, st, audit.Entry{
		OrgID: p.OrgID, At: a.now(), ActorKind: audit.ActorUser, ActorID: &actor,
		Trigger: auditTrigger(p), ActionKind: audit.ActionUpdateService,
		Target: host.Name + "/" + name, Result: result, Detail: detail,
	})
}

// updateRunLimit reads limit, defaulting to 20 and capping at 100.
// A missing, non-numeric or non-positive value uses the default.
func updateRunLimit(r *http.Request) int {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return 20
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 20
	}
	if n > 100 {
		return 100
	}
	return n
}
