package api

import (
	"encoding/json"
	"net/http"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/store"
)

func (a *API) registerAudit(mux *http.ServeMux) {
	mux.Handle("GET /api/audit", a.authenticate(a.requireAdmin(http.HandlerFunc(a.handleListAudit))))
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
	if v := q.Get("before"); v != "" {
		t, err := parseTimeParam(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "before must be RFC3339")
			return
		}
		f.Before = t
		if id := q.Get("beforeId"); id != "" {
			bid, err := uuid.Parse(id)
			if err != nil {
				writeError(w, http.StatusBadRequest, "beforeId must be a uuid")
				return
			}
			f.BeforeID = bid
		}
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
	writeJSON(w, http.StatusOK, map[string]any{"entries": out})
}

func auditJSON(e store.AuditLog) map[string]any {
	row := map[string]any{
		"id":         e.ID.String(),
		"at":         rfc3339(e.At),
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
