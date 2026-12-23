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
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/updates"
)

func (a *API) registerUpdates(mux *http.ServeMux) {
	a.route(mux, "POST /api/hosts/{id}/containers/{cid}/update", a.authenticate(http.HandlerFunc(a.handleStartUpdate)))
	a.route(mux, "GET /api/hosts/{id}/update-runs", a.authenticate(http.HandlerFunc(a.handleListUpdateRuns)))
	a.route(mux, "GET /api/hosts/{id}/update-policies", a.authenticate(http.HandlerFunc(a.handleListUpdatePolicies)))
	a.route(mux, "PUT /api/hosts/{id}/stacks/{stack}/update-policy", a.authenticate(a.requireAdmin(http.HandlerFunc(a.handlePutUpdatePolicy))))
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
	out := updates.SendRun(sendCtx, sender, updates.SendRequest{
		HostID: host.ID, Run: run,
		Authorization: agentv1.Authorization_AUTHORIZATION_USER,
	})
	switch out.Kind {
	case updates.SendNotDelivered:
		a.finishUpdate(r.Context(), st, p.OrgID, host.ID, run.ID, store.UpdateFailed, "host not connected")
		a.auditUpdate(r.Context(), st, p, host, ct, "failed", run, "host not connected")
		writeError(w, http.StatusServiceUnavailable, "host not connected")
	case updates.SendError:
		// The command may already be in the outbox. Leave the run pending.
		a.log.Error("send update", "err", out.Err, "run_id", run.ID)
		a.auditUpdate(r.Context(), st, p, host, ct, "started", run, "")
		writeJSON(w, http.StatusAccepted, map[string]string{"runId": run.ID.String()})
	case updates.SendTerminal:
		msg := truncateBytes(out.Detail, 300)
		a.finishUpdate(r.Context(), st, p.OrgID, host.ID, run.ID, out.Status, msg)
		a.auditUpdate(r.Context(), st, p, host, ct, out.Result, run, msg)
		writeError(w, http.StatusConflict, msg)
	case updates.SendCommandError:
		msg := truncateBytes(out.Detail, 300)
		// The UpdateEvent is authoritative. Only a refusal from before any
		// update logic, or an unimplemented command, is never followed by an
		// event; every other error stays pending so the event can settle it.
		a.auditUpdate(r.Context(), st, p, host, ct, "started", run, "")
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

type updatePolicyJSON struct {
	Stack        string `json:"stack"`
	Mode         string `json:"mode"`
	Window       string `json:"window"`
	PatchOnly    bool   `json:"patchOnly"`
	Paused       bool   `json:"paused"`
	PausedReason string `json:"pausedReason"`
	PausedAt     string `json:"pausedAt"`
	UpdatedAt    string `json:"updatedAt"`
}

func policyJSON(p store.UpdatePolicy) updatePolicyJSON {
	out := updatePolicyJSON{
		Stack: p.Stack, Mode: p.Mode, Window: p.Window, PatchOnly: p.PatchOnly,
		Paused: p.Paused, UpdatedAt: rfc3339(p.UpdatedAt),
	}
	if p.Paused {
		out.PausedReason = p.PausedStatus
		if !p.PausedAt.IsZero() {
			out.PausedAt = rfc3339(p.PausedAt)
		}
	}
	return out
}

func (a *API) handleListUpdatePolicies(w http.ResponseWriter, r *http.Request) {
	st, p := a.scoped(r)
	hostID, ok := parseHostID(w, r.PathValue("id"))
	if !ok {
		return
	}
	if _, ok := a.requireHost(w, r, st, p.OrgID, hostID); !ok {
		return
	}
	rows, err := st.ListUpdatePolicies(r.Context(), p.OrgID, hostID)
	if err != nil {
		a.log.Error("list update policies", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	out := make([]updatePolicyJSON, 0, len(rows))
	for _, row := range rows {
		out = append(out, policyJSON(row))
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": out})
}

func (a *API) handlePutUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	st, p := a.scoped(r)
	hostID, ok := parseHostID(w, r.PathValue("id"))
	if !ok {
		return
	}
	host, ok := a.requireHost(w, r, st, p.OrgID, hostID)
	if !ok {
		return
	}
	stack := r.PathValue("stack")
	if stack == "" || len(stack) > 128 {
		writeError(w, http.StatusBadRequest, "invalid stack")
		return
	}
	var in struct {
		Mode      string `json:"mode"`
		Window    string `json:"window"`
		PatchOnly *bool  `json:"patchOnly"`
		Resume    bool   `json:"resume"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if in.Mode != store.UpdatePolicyManual && in.Mode != store.UpdatePolicyAuto {
		writeError(w, http.StatusBadRequest, "invalid mode")
		return
	}
	if _, err := updates.InWindow(in.Window, a.now()); err != nil {
		writeError(w, http.StatusBadRequest, "invalid window")
		return
	}
	containers, err := st.ListContainers(r.Context(), p.OrgID, host.ID)
	if err != nil {
		a.log.Error("list containers for policy", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	found := false
	for _, ct := range containers {
		if ct.Stack == stack {
			found = true
			break
		}
	}
	// A Stack that is gone can still be set to manual: otherwise a paused
	// policy, and its alert, could never be cleared.
	if !found && in.Mode == store.UpdatePolicyManual {
		stored, err := st.ListUpdatePolicies(r.Context(), p.OrgID, host.ID)
		if err != nil {
			a.log.Error("list update policies", "err", err)
			writeError(w, http.StatusServiceUnavailable, "try again")
			return
		}
		for _, row := range stored {
			if row.Stack == stack {
				found = true
				break
			}
		}
	}
	if !found {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if in.Mode == store.UpdatePolicyAuto && host.Info.Mode != "deploy" {
		writeError(w, http.StatusConflict, "host is not in deploy mode")
		return
	}
	patchOnly := true
	if in.PatchOnly != nil {
		patchOnly = *in.PatchOnly
	}
	actor := p.UserID
	stored, err := st.PutUpdatePolicy(r.Context(), store.UpdatePolicy{
		OrgID: p.OrgID, HostID: host.ID, Stack: stack,
		Mode: in.Mode, Window: in.Window, PatchOnly: patchOnly, UpdatedBy: &actor,
	}, in.Resume)
	if err != nil {
		a.log.Error("put update policy", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	a.recordAudit(r.Context(), st, audit.Entry{
		OrgID: p.OrgID, At: a.now(), ActorKind: audit.ActorUser, ActorID: &actor,
		Trigger: auditTrigger(p), ActionKind: audit.ActionSettingChange,
		Target: host.Name + "/" + stack, Result: "ok",
		Detail: map[string]any{
			"mode": in.Mode, "window": in.Window, "patch_only": patchOnly, "resume": in.Resume,
		},
	})
	writeJSON(w, http.StatusOK, policyJSON(stored))
}
