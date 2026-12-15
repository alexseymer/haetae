package api

import (
	"net/http"
	"time"

	"github.com/alexseymer/haetae/internal/changes"
)

const baselineText = "No earlier snapshot yet: the first one is the baseline."

func (a *API) registerChanges(mux *http.ServeMux) {
	a.route(mux, "GET /api/hosts/{id}/changes", a.authenticate(http.HandlerFunc(a.handleHostChanges)))
}

// handleHostChanges compares the Host's newest snapshot at or before `since`
// (default: the newest one) with a snapshot built now. JSON by default,
// plain text with format=text.
func (a *API) handleHostChanges(w http.ResponseWriter, r *http.Request) {
	st, p := a.scoped(r)
	hostID, ok := parseHostID(w, r.PathValue("id"))
	if !ok {
		return
	}
	if _, ok := a.requireHost(w, r, st, p.OrgID, hostID); !ok {
		return
	}

	now := time.Now().UTC()
	at := now
	if s := r.URL.Query().Get("since"); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			writeError(w, http.StatusBadRequest, "since must be an RFC 3339 time")
			return
		}
		at = t
	}
	asText := r.URL.Query().Get("format") == "text"

	prev, found, err := st.HostSnapshotBefore(r.Context(), p.OrgID, hostID, at)
	if err != nil {
		a.log.Error("host snapshot before", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	if !found {
		if asText {
			writeText(w, baselineText)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"baseline": true, "changes": []changes.Change{}})
		return
	}

	cur, err := st.BuildHostSnapshot(r.Context(), p.OrgID, hostID, now)
	if err != nil {
		a.log.Error("build host snapshot", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	deploys, err := st.DeployWindows(r.Context(), p.OrgID, hostID, prev.TakenAt, now)
	if err != nil {
		a.log.Error("deploy windows", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	cs := changes.Compute(prev, cur, deploys)
	if cs == nil {
		cs = []changes.Change{}
	}

	if asText {
		writeText(w, changes.Text(cs))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"host_id":  hostID.String(),
		"from":     rfc3339(prev.TakenAt),
		"to":       rfc3339(now),
		"baseline": false,
		"changes":  cs,
	})
}

func writeText(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body)) //nolint:gosec // G705: served as text/plain with nosniff, never HTML
}
