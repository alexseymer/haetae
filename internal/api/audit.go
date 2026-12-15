package api

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/audit"
	"github.com/alexseymer/haetae/internal/store"
)

// auditTrigger is the trigger an action is recorded with: api for a request
// made with an API token, ui for a browser session (ADR 0004).
func auditTrigger(p Principal) string {
	if p.TokenID != uuid.Nil {
		return audit.TriggerAPI
	}
	return audit.TriggerUI
}

// recordAudit is fail-open for API actions that already succeeded.
func (a *API) recordAudit(ctx context.Context, st audit.Inserter, e audit.Entry) {
	if err := audit.Record(ctx, st, e); err != nil {
		a.log.Error("audit: record action failed", "err", err, "org", e.OrgID, "action", e.ActionKind)
	}
}

func (a *API) registerAudit(mux *http.ServeMux) {
	a.route(mux, "GET /api/audit", a.authenticate(a.requireAdmin(http.HandlerFunc(a.handleListAudit))))
}

func (a *API) handleListAudit(w http.ResponseWriter, r *http.Request) {
	st, p := a.scoped(r)
	f := store.AuditFilter{Limit: parseLimitQuery(r, 50)}
	q := r.URL.Query()
	if v := q.Get("actionKind"); v != "" {
		f.ActionKind = v
	}
	if v := q.Get("actorKind"); v != "" {
		f.ActorKind = v
	}
	if v := q.Get("actorId"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "actorId must be a uuid")
			return
		}
		f.ActorID = &id
	}
	if v := q.Get("from"); v != "" {
		t, err := parseTimeParam(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "from must be RFC3339")
			return
		}
		f.From = t
	}
	if v := q.Get("to"); v != "" {
		t, err := parseTimeParam(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "to must be RFC3339")
			return
		}
		f.To = t
	}
	if !f.From.IsZero() && !f.To.IsZero() && f.From.After(f.To) {
		writeError(w, http.StatusBadRequest, "from must be before or equal to to")
		return
	}
	before := q.Get("before")
	beforeID := q.Get("beforeId")
	switch {
	case before == "" && beforeID == "":
		// no cursor
	case before != "" && beforeID != "":
		t, err := parseTimeParam(before)
		if err != nil {
			writeError(w, http.StatusBadRequest, "before must be RFC3339")
			return
		}
		bid, err := uuid.Parse(beforeID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "beforeId must be a uuid")
			return
		}
		f.Before = t
		f.BeforeID = bid
	default:
		writeError(w, http.StatusBadRequest, "before and beforeId are required together")
		return
	}

	list, err := st.ListAuditLogs(r.Context(), p.OrgID, f)
	if err != nil {
		a.log.Error("list audit", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	out := make([]map[string]any, 0, len(list))
	for _, e := range list {
		out = append(out, auditJSON(e))
	}
	resp := map[string]any{"entries": out}
	if len(list) > 0 && len(list) >= f.Limit {
		last := list[len(list)-1]
		resp["next"] = map[string]any{
			"at": rfc3339Micro(last.At),
			"id": last.ID.String(),
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func auditJSON(e store.AuditLog) map[string]any {
	row := map[string]any{
		"id":         e.ID.String(),
		"at":         rfc3339Micro(e.At),
		"actorKind":  e.ActorKind,
		"trigger":    e.Trigger,
		"actionKind": e.ActionKind,
		"target":     e.Target,
		"result":     e.Result,
	}
	if e.ActorID != nil {
		row["actorId"] = e.ActorID.String()
	} else {
		row["actorId"] = nil
	}
	var detail any = map[string]any{}
	if len(e.Detail) > 0 {
		_ = json.Unmarshal(e.Detail, &detail)
	}
	row["detail"] = detail
	return row
}

// rfc3339Micro keeps keyset cursors aligned with timestamptz microseconds.
func rfc3339Micro(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000000Z07:00")
}
