package api

import (
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/audit"
	"github.com/alexseymer/haetae/internal/store"
)

// defaultTokenDays is the lifetime of a token created without ttlDays (ADR 0004).
const defaultTokenDays = 30

// tokenScopes are the scopes a token may have (ADR 0004).
var tokenScopes = map[string]bool{"read": true, "restart": true, "update": true, "admin": true}

func (a *API) registerTokens(mux *http.ServeMux) {
	// Token management is administrator session only: writeClasses refuses
	// every token on POST and DELETE, and the GET handler refuses one itself.
	a.route(mux, "GET /api/tokens", a.authenticate(a.requireAdmin(http.HandlerFunc(a.handleListTokens))))
	a.route(mux, "POST /api/tokens", a.authenticate(a.requireAdmin(http.HandlerFunc(a.handleCreateToken))))
	a.route(mux, "DELETE /api/tokens/{id}", a.authenticate(a.requireAdmin(http.HandlerFunc(a.handleRevokeToken))))
}

// tokenJSON is a token's record. It never carries the token or its hash.
func tokenJSON(t store.APIToken) map[string]any {
	return map[string]any{
		"id":         t.ID.String(),
		"name":       t.Name,
		"scope":      t.Scope,
		"createdBy":  t.CreatedBy.String(),
		"createdAt":  rfc3339(t.CreatedAt),
		"expiresAt":  rfc3339(t.ExpiresAt),
		"revokedAt":  rfc3339Ptr(t.RevokedAt),
		"lastUsedAt": rfc3339Ptr(t.LastUsedAt),
	}
}

func (a *API) handleListTokens(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if p.TokenID != uuid.Nil {
		writeError(w, http.StatusForbidden, "tokens cannot manage tokens")
		return
	}
	list, err := a.st.ListAPITokens(r.Context(), p.OrgID)
	if err != nil {
		a.log.Error("list api tokens", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	out := make([]map[string]any, 0, len(list))
	for _, t := range list {
		out = append(out, tokenJSON(t))
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": out})
}

func (a *API) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name    string `json:"name"`
		Scope   string `json:"scope"`
		TTLDays int    `json:"ttlDays"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	name := strings.TrimSpace(in.Name)
	if n := utf8.RuneCountInString(name); n < 1 || n > 64 {
		writeError(w, http.StatusBadRequest, "name must be 1 to 64 characters")
		return
	}
	if !tokenScopes[in.Scope] {
		writeError(w, http.StatusBadRequest, "scope must be read, restart, update or admin")
		return
	}
	days := in.TTLDays
	if days == 0 {
		days = defaultTokenDays
	}
	if days < 1 || days > 90 {
		writeError(w, http.StatusBadRequest, "ttlDays must be 1 to 90")
		return
	}

	st, p := a.scoped(r)
	now := a.now()
	// The owner store: tokens are not readable by the restricted role (ADR 0004).
	plain, tok, err := a.st.CreateAPIToken(r.Context(), p.OrgID, p.UserID, name, in.Scope,
		now.Add(time.Duration(days)*24*time.Hour))
	if err != nil {
		a.log.Error("create api token", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	actor := p.UserID
	a.recordAudit(r.Context(), st, audit.Entry{
		OrgID: p.OrgID, At: now, ActorKind: audit.ActorUser, ActorID: &actor,
		Trigger: auditTrigger(p), ActionKind: audit.ActionTokenCreate,
		Target: tok.Name, Result: "ok",
		Detail: map[string]any{"scope": tok.Scope, "ttlDays": days},
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":     plain,
		"id":        tok.ID.String(),
		"name":      tok.Name,
		"scope":     tok.Scope,
		"expiresAt": rfc3339(tok.ExpiresAt),
	})
}

func (a *API) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	st, p := a.scoped(r)
	now := a.now()
	if err := a.st.RevokeAPIToken(r.Context(), p.OrgID, id, now); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		a.log.Error("revoke api token", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	actor := p.UserID
	a.recordAudit(r.Context(), st, audit.Entry{
		OrgID: p.OrgID, At: now, ActorKind: audit.ActorUser, ActorID: &actor,
		Trigger: auditTrigger(p), ActionKind: audit.ActionTokenRevoke,
		Target: id.String(), Result: "ok",
		Detail: map[string]any{},
	})
	w.WriteHeader(http.StatusNoContent)
}
