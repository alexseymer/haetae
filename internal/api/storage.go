package api

import (
	"net/http"
)

func (a *API) registerStorage(mux *http.ServeMux) {
	a.route(mux, "GET /api/settings/storage", a.authenticate(a.requireAdmin(http.HandlerFunc(a.handleStorage))))
}

// handleStorage answers the size of the database and its largest tables.
// The numbers are instance-wide, so the unscoped store is used.
func (a *API) handleStorage(w http.ResponseWriter, r *http.Request) {
	stats, err := a.st.StorageStats(r.Context())
	if err != nil {
		a.log.Error("storage: stats failed", "err", err)
		writeError(w, http.StatusInternalServerError, "could not read storage size")
		return
	}
	writeJSON(w, http.StatusOK, stats)
}
