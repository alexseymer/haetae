package api

import (
	"errors"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/audit"
	"github.com/alexseymer/haetae/internal/store"
)

// Accepted risks (#65). Limits follow the store: vulnerability ids 3 to 64
// characters, reasons 3 to 500, terms 1 to 365 days.
const (
	riskVulnIDMin  = 3
	riskVulnIDMax  = 64
	riskReasonMin  = 3
	riskReasonMax  = 500
	riskImageIDMax = 256
	riskMaxDays    = 365
)

type vulnExceptionIn struct {
	VulnID        string `json:"vulnId"`
	ImageID       string `json:"imageId"`
	HostID        string `json:"hostId"`
	Reason        string `json:"reason"`
	ExpiresInDays int    `json:"expiresInDays"`
}

// handleCreateVulnException: POST /api/vuln-exceptions (admin) accepts a risk
// for one image, one Host or everywhere in the organisation.
func (a *API) handleCreateVulnException(w http.ResponseWriter, r *http.Request) {
	st, p := a.scoped(r)
	var in vulnExceptionIn
	if !decodeJSON(w, r, &in) {
		return
	}
	vulnID := strings.TrimSpace(in.VulnID)
	reason := strings.TrimSpace(in.Reason)
	imageID := strings.TrimSpace(in.ImageID)
	switch {
	case len(vulnID) < riskVulnIDMin || len(vulnID) > riskVulnIDMax:
		writeError(w, http.StatusBadRequest, "vulnId must be 3 to 64 characters")
		return
	case len(reason) < riskReasonMin || len(reason) > riskReasonMax:
		writeError(w, http.StatusBadRequest, "reason must be 3 to 500 characters")
		return
	case in.ExpiresInDays < 1 || in.ExpiresInDays > riskMaxDays:
		writeError(w, http.StatusBadRequest, "expiresInDays must be between 1 and 365")
		return
	case len(imageID) > riskImageIDMax:
		writeError(w, http.StatusBadRequest, "imageId is too long")
		return
	}

	var imageIDPtr *string
	if imageID != "" {
		imageIDPtr = &imageID
	}
	var hostIDPtr *uuid.UUID
	if h := strings.TrimSpace(in.HostID); h != "" {
		hid, err := uuid.Parse(h)
		if err != nil {
			writeError(w, http.StatusBadRequest, "hostId must be a uuid")
			return
		}
		if _, ok := a.requireHost(w, r, st, p.OrgID, hid); !ok {
			return
		}
		hostIDPtr = &hid
	}

	now := a.now()
	exc, err := st.CreateVulnException(r.Context(), store.VulnException{
		OrgID:     p.OrgID,
		VulnID:    vulnID,
		ImageID:   imageIDPtr,
		HostID:    hostIDPtr,
		Reason:    reason,
		CreatedBy: p.UserID,
		ExpiresAt: now.Add(time.Duration(in.ExpiresInDays) * 24 * time.Hour),
	})
	if err != nil {
		a.log.Error("create vuln exception", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	actor := p.UserID
	a.recordAudit(r.Context(), st, audit.Entry{
		OrgID: p.OrgID, At: now, ActorKind: audit.ActorUser, ActorID: &actor,
		Trigger: auditTrigger(p), ActionKind: audit.ActionRiskAccept,
		Target: vulnID, Result: "ok",
		Detail: map[string]any{
			"scope":        riskScope(exc.ImageID, exc.HostID),
			"days":         in.ExpiresInDays,
			"exception_id": exc.ID.String(),
		},
	})
	writeJSON(w, http.StatusCreated, vulnExceptionJSON(exc, now))
}

// handleListVulnExceptions: GET /api/vuln-exceptions lists the active accepted
// risks; ?all=1 includes the revoked and expired ones.
func (a *API) handleListVulnExceptions(w http.ResponseWriter, r *http.Request) {
	st, _ := a.scoped(r)
	now := a.now()
	list, err := st.ListVulnExceptions(r.Context(), r.URL.Query().Get("all") == "1", now)
	if err != nil {
		a.log.Error("list vuln exceptions", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	out := make([]map[string]any, 0, len(list))
	for _, e := range list {
		out = append(out, vulnExceptionJSON(e, now))
	}
	writeJSON(w, http.StatusOK, map[string]any{"exceptions": out})
}

// handleRevokeVulnException: DELETE /api/vuln-exceptions/{id} (admin) ends an
// accepted risk now. The record stays for the audit trail.
func (a *API) handleRevokeVulnException(w http.ResponseWriter, r *http.Request) {
	st, p := a.scoped(r)
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	now := a.now()
	list, err := st.ListVulnExceptions(r.Context(), true, now)
	if err != nil {
		a.log.Error("list vuln exceptions", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	var target *store.VulnException
	for i := range list {
		if list[i].ID == id {
			target = &list[i]
			break
		}
	}
	if target == nil || target.RevokedAt != nil {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if err := st.RevokeVulnException(r.Context(), id, now); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		a.log.Error("revoke vuln exception", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	actor := p.UserID
	a.recordAudit(r.Context(), st, audit.Entry{
		OrgID: p.OrgID, At: now, ActorKind: audit.ActorUser, ActorID: &actor,
		Trigger: auditTrigger(p), ActionKind: audit.ActionRiskRevoke,
		Target: target.VulnID, Result: "ok",
		Detail: map[string]any{
			"scope":        riskScope(target.ImageID, target.HostID),
			"days":         riskTermDays(*target),
			"exception_id": id.String(),
		},
	})
	w.WriteHeader(http.StatusNoContent)
}

// acceptedBy returns the accepted risk that covers a finding, if one does.
func acceptedBy(active []store.VulnException, vulnID, imageID string, hostID uuid.UUID) (store.VulnException, bool) {
	for _, e := range active {
		if e.Matches(vulnID, imageID, hostID) {
			return e, true
		}
	}
	return store.VulnException{}, false
}

func riskScope(imageID *string, hostID *uuid.UUID) string {
	switch {
	case imageID != nil && hostID != nil:
		return "image_host"
	case imageID != nil:
		return "image"
	case hostID != nil:
		return "host"
	default:
		return "everywhere"
	}
}

// riskTermDays is the term the record was accepted for, in whole days.
func riskTermDays(e store.VulnException) int {
	return int(math.Round(e.ExpiresAt.Sub(e.CreatedAt).Hours() / 24))
}

func vulnExceptionJSON(e store.VulnException, now time.Time) map[string]any {
	var imageID, hostID any
	if e.ImageID != nil {
		imageID = *e.ImageID
	}
	if e.HostID != nil {
		hostID = e.HostID.String()
	}
	return map[string]any{
		"id":        e.ID.String(),
		"vulnId":    e.VulnID,
		"imageId":   imageID,
		"hostId":    hostID,
		"scope":     riskScope(e.ImageID, e.HostID),
		"reason":    e.Reason,
		"createdBy": e.CreatedBy.String(),
		"createdAt": rfc3339(e.CreatedAt),
		"expiresAt": rfc3339(e.ExpiresAt),
		"revokedAt": rfc3339Ptr(e.RevokedAt),
		"active":    e.RevokedAt == nil && e.ExpiresAt.After(now),
	}
}
