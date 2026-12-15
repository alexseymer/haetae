package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/vuln"
)

// handleContainerSBOM serves the stored SBOM of a container's image as
// CycloneDX 1.5 JSON. It uses the newest scan with status ok, so a newer failed
// scan does not hide the inventory.
func (a *API) handleContainerSBOM(w http.ResponseWriter, r *http.Request) {
	st, p := a.scoped(r)
	hostID, ok := parseHostID(w, r.PathValue("id"))
	if !ok {
		return
	}
	if _, ok := a.requireHost(w, r, st, p.OrgID, hostID); !ok {
		return
	}
	containerID := r.PathValue("cid")

	sc, err := st.LatestOKScanForContainer(r.Context(), p.OrgID, hostID, containerID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		a.log.Error("latest ok scan", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	if err != nil {
		writeError(w, http.StatusNotFound, "no inventory for this container yet")
		return
	}

	sb, err := st.LoadSbom(r.Context(), p.OrgID, sc.ImageID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		a.log.Error("load sbom", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	if err != nil {
		writeError(w, http.StatusNotFound, "no inventory for this container yet")
		return
	}

	created := sc.CreatedAt
	if sc.FinishedAt != nil {
		created = *sc.FinishedAt
	}
	body, err := vuln.CycloneDX(sc.Image, sc.ImageID, created, sb.Packages)
	if err != nil {
		a.log.Error("render sbom", "err", err)
		writeError(w, http.StatusInternalServerError, "try again")
		return
	}

	w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
	w.Header().Set("Content-Disposition", `attachment; filename="sbom-`+shortImageID(sc.ImageID)+`.cdx.json"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// shortImageID returns the first 12 hex characters after the sha256: prefix,
// reduced to [A-Za-z0-9._-] so it is safe in a file name.
func shortImageID(imageID string) string {
	id := strings.TrimPrefix(imageID, "sha256:")
	if len(id) > 12 {
		id = id[:12]
	}
	var b strings.Builder
	for _, c := range id {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
			b.WriteRune(c)
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}
