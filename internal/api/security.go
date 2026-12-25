package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/audit"
	"github.com/alexseymer/haetae/internal/deploys"
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
	"github.com/alexseymer/haetae/internal/store"
)

const scanRateLimit = time.Minute

func (a *API) registerSecurity(mux *http.ServeMux) {
	a.route(mux, "GET /api/hosts/{id}/security", a.authenticate(http.HandlerFunc(a.handleHostSecurity)))
	a.route(mux, "GET /api/hosts/{id}/vulnerabilities", a.authenticate(http.HandlerFunc(a.handleHostVulnerabilities)))
	a.route(mux, "GET /api/hosts/{id}/vulnerabilities/history", a.authenticate(http.HandlerFunc(a.handleHostVulnerabilityHistory)))
	a.route(mux, "GET /api/vuln-exceptions", a.authenticate(http.HandlerFunc(a.handleListVulnExceptions)))
	a.route(mux, "POST /api/vuln-exceptions", a.authenticate(a.requireAdmin(http.HandlerFunc(a.handleCreateVulnException))))
	a.route(mux, "DELETE /api/vuln-exceptions/{id}", a.authenticate(a.requireAdmin(http.HandlerFunc(a.handleRevokeVulnException))))
	a.route(mux, "POST /api/hosts/{id}/containers/{cid}/scan", a.authenticate(a.requireAdmin(http.HandlerFunc(a.handleForceScan))))
	a.route(mux, "GET /api/hosts/{id}/containers/{cid}/sbom", a.authenticate(http.HandlerFunc(a.handleContainerSBOM)))
	a.route(mux, "GET /api/hosts/{id}/outbound", a.authenticate(http.HandlerFunc(a.handleHostOutbound)))
	a.route(mux, "GET /api/hosts/{id}/image-updates", a.authenticate(http.HandlerFunc(a.handleHostImageUpdates)))
	a.route(mux, "GET /api/settings/updates", a.authenticate(http.HandlerFunc(a.handleGetUpdateSettings)))
	a.route(mux, "PUT /api/settings/updates", a.authenticate(a.requireAdmin(http.HandlerFunc(a.handlePutUpdateSettings))))
}

func (a *API) handleHostSecurity(w http.ResponseWriter, r *http.Request) {
	st, p := a.scoped(r)
	hostID, ok := parseHostID(w, r.PathValue("id"))
	if !ok {
		return
	}
	if _, ok := a.requireHost(w, r, st, p.OrgID, hostID); !ok {
		return
	}

	hs, err := st.GetHostSecurity(r.Context(), p.OrgID, hostID)
	conntrack := map[string]any{
		"state":        "unavailable",
		"reason":       "no report yet",
		"notMonitored": []string{},
	}
	if err == nil {
		notMon := hs.NotMonitored
		if notMon == nil {
			notMon = []string{}
		}
		conntrack = map[string]any{
			"state":        hs.ConntrackState,
			"reason":       hs.ConntrackReason,
			"notMonitored": notMon,
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		a.log.Error("get host security", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}

	ms, err := st.ListMisconfigs(r.Context(), p.OrgID, hostID, true)
	if err != nil {
		a.log.Error("list misconfigs", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	nameByID := containerNames(r.Context(), st, p.OrgID, hostID)
	misOut := make([]map[string]any, 0, len(ms))
	for _, m := range ms {
		misOut = append(misOut, map[string]any{
			"containerId":   m.ContainerID,
			"containerName": nameByID[m.ContainerID],
			"kind":          m.Kind,
			"severity":      m.Severity,
			"detail":        m.Detail,
			"firstSeen":     rfc3339(m.FirstSeen),
			"lastSeen":      rfc3339(m.LastSeen),
		})
	}

	badge, err := st.HostVulnBadgeSummary(r.Context(), p.OrgID, hostID)
	if err != nil {
		a.log.Error("host vuln summary", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"conntrack":  conntrack,
		"misconfigs": misOut,
		"summary": map[string]any{
			"critical": badge.Critical,
			"high":     badge.High,
			"medium":   badge.Medium,
			"low":      badge.Low,
		},
		"scanFailed":   badge.ScanFailed,
		"matchPending": badge.Pending,
	})
}

func (a *API) handleHostVulnerabilities(w http.ResponseWriter, r *http.Request) {
	st, p := a.scoped(r)
	hostID, ok := parseHostID(w, r.PathValue("id"))
	if !ok {
		return
	}
	if _, ok := a.requireHost(w, r, st, p.OrgID, hostID); !ok {
		return
	}

	views, err := st.ContainerVulnViews(r.Context(), p.OrgID, hostID)
	if err != nil {
		a.log.Error("container vuln views", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	accepted, err := st.ListVulnExceptions(r.Context(), false, a.now())
	if err != nil {
		a.log.Error("list vuln exceptions", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	known, err := knownExploitedIDs(r.Context(), st, views)
	if err != nil {
		a.log.Error("known exploited", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	// Without a loaded catalogue the answer is unknown (null), not false.
	catalogue, err := st.KEVLoaded(r.Context())
	if err != nil {
		a.log.Error("known exploited catalogue", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	knownExploited := func(id string) any {
		if !catalogue {
			return nil
		}
		return known[id]
	}
	containers := make([]map[string]any, 0, len(views))
	for _, v := range views {
		findings := make([]map[string]any, 0, len(v.Findings))
		for _, f := range v.Findings {
			urls := f.URLs
			if urls == nil {
				urls = []string{}
			}
			entry := map[string]any{
				"vulnId":         f.VulnID,
				"package":        f.Package,
				"version":        f.Version,
				"fixedVersion":   f.FixedVersion,
				"severity":       f.Severity,
				"description":    f.Description,
				"urls":           urls,
				"accepted":       false,
				"exceptionId":    nil,
				"acceptedUntil":  nil,
				"knownExploited": knownExploited(f.VulnID),
			}
			if e, ok := acceptedBy(accepted, f.VulnID, v.ImageID, hostID); ok {
				entry["accepted"] = true
				entry["exceptionId"] = e.ID.String()
				entry["acceptedUntil"] = rfc3339(e.ExpiresAt)
			}
			findings = append(findings, entry)
		}
		matchStatus := v.MatchStatus
		if matchStatus == "" {
			matchStatus = "none"
		}
		unreadableFiles := v.UnreadableFiles
		if unreadableFiles == nil {
			unreadableFiles = []string{}
		}
		containers = append(containers, map[string]any{
			"containerId": v.ContainerID,
			"name":        v.Name,
			"image":       v.Image,
			"imageId":     v.ImageID,
			"scan": map[string]any{
				"status":          v.ScanStatus,
				"error":           v.ScanError,
				"at":              rfc3339Ptr(v.ScanAt),
				"tool":            v.ToolVersion,
				"unreadableCount": v.UnreadableCount,
				"unreadableFiles": unreadableFiles,
			},
			"match": map[string]any{
				"status":    matchStatus,
				"error":     v.MatchError,
				"dbBuiltAt": rfc3339Ptr(v.DBBuiltAt),
			},
			"counts": map[string]any{
				"critical": v.Counts.Critical,
				"high":     v.Counts.High,
				"medium":   v.Counts.Medium,
				"low":      v.Counts.Low,
				"unknown":  v.Counts.Unknown + v.Counts.Negligible,
			},
			"findings": findings,
		})
	}

	vdb, err := st.GetVulnDB(r.Context())
	if err != nil {
		a.log.Error("get vuln db", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	configured := vdb.Status != store.VulnDBDisabled && vdb.Status != store.VulnDBNone
	db := map[string]any{
		"status":     vdb.Status,
		"builtAt":    rfc3339Ptr(vdb.BuiltAt),
		"checkedAt":  rfc3339Ptr(vdb.CheckedAt),
		"error":      vdb.Error,
		"configured": configured,
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"containers": containers,
		"db":         db,
	})
}

// findingHistoryMaxDays is the longest range of the Finding history; the
// store keeps 400 days.
const findingHistoryMaxDays = 400

// handleHostVulnerabilityHistory returns the daily open Finding counts of a
// Host, oldest first, for the last `days` UTC days (default 30, 1 to 400).
// Days without a row are absent.
func (a *API) handleHostVulnerabilityHistory(w http.ResponseWriter, r *http.Request) {
	st, p := a.scoped(r)
	hostID, ok := parseHostID(w, r.PathValue("id"))
	if !ok {
		return
	}
	days := 30
	if s := r.URL.Query().Get("days"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > findingHistoryMaxDays {
			writeError(w, http.StatusBadRequest, "days must be between 1 and 400")
			return
		}
		days = n
	}
	if _, ok := a.requireHost(w, r, st, p.OrgID, hostID); !ok {
		return
	}
	today := time.Now().UTC().Truncate(24 * time.Hour)
	rows, err := st.FindingHistory(r.Context(), p.OrgID, hostID, today.AddDate(0, 0, -(days-1)))
	if err != nil {
		a.log.Error("finding history", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, d := range rows {
		out = append(out, map[string]any{
			"day":      d.Day.Format("2006-01-02"),
			"critical": d.Counts.Critical,
			"high":     d.Counts.High,
			"medium":   d.Counts.Medium,
			"low":      d.Counts.Low,
			"unknown":  d.Counts.Unknown,
			"accepted": d.Counts.Accepted,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleForceScan(w http.ResponseWriter, r *http.Request) {
	st, p := a.scoped(r)
	hostID, ok := parseHostID(w, r.PathValue("id"))
	if !ok {
		return
	}
	if _, ok := a.requireHost(w, r, st, p.OrgID, hostID); !ok {
		return
	}
	cid := r.PathValue("cid")
	if cid == "" || len(cid) > 128 {
		writeError(w, http.StatusBadRequest, "invalid container id")
		return
	}
	belongs, err := st.ContainerBelongsToHost(r.Context(), p.OrgID, hostID, cid)
	if err != nil {
		a.log.Error("container belongs", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	if !belongs {
		writeError(w, http.StatusNotFound, "not found")
		return
	}

	// Empty body is required for CSRF (JSON content-type); accept {}.
	var in struct{}
	if r.ContentLength != 0 {
		if !decodeJSON(w, r, &in) {
			return
		}
	}

	key := hostID.String() + "|" + cid
	if !a.allowScan(key) {
		writeError(w, http.StatusTooManyRequests, "scan already requested; try again in a minute")
		return
	}

	sender := a.commandSender()
	if sender == nil || !sender.Connected(hostID) {
		a.clearScan(key)
		writeError(w, http.StatusServiceUnavailable, "host is not connected")
		return
	}

	scanID := uuid.New().String()
	cmd := &agentv1.Command{
		Kind: &agentv1.Command_ScanContainer{
			ScanContainer: &agentv1.ScanContainer{
				ScanId:      scanID,
				ContainerId: cid,
			},
		},
	}
	sendCtx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := a.recheckToken(sendCtx, p); err != nil {
		a.clearScan(key)
		writeError(w, http.StatusUnauthorized, "invalid API token")
		return
	}
	res, err := sender.Send(sendCtx, hostID, cmd)
	if err != nil {
		a.clearScan(key)
		if errors.Is(err, deploys.ErrNotDelivered) {
			writeError(w, http.StatusServiceUnavailable, "host is not connected")
			return
		}
		a.log.Error("send scan command", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	if res != nil && res.GetError() != "" {
		a.clearScan(key)
		writeError(w, http.StatusBadRequest, res.GetError())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"accepted": true,
		"scanId":   scanID,
	})
}

func (a *API) handleHostOutbound(w http.ResponseWriter, r *http.Request) {
	st, p := a.scoped(r)
	hostID, ok := parseHostID(w, r.PathValue("id"))
	if !ok {
		return
	}
	if _, ok := a.requireHost(w, r, st, p.OrgID, hostID); !ok {
		return
	}
	limit := parseLimitQuery(r, 200)
	conns, err := st.ListOutbound(r.Context(), p.OrgID, hostID, limit)
	if err != nil {
		a.log.Error("list outbound", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	nameByID := containerNames(r.Context(), st, p.OrgID, hostID)
	out := make([]map[string]any, 0, len(conns))
	for _, c := range conns {
		out = append(out, map[string]any{
			"containerId":   c.ContainerID,
			"containerName": nameByID[c.ContainerID],
			"dstIp":         c.DstIP,
			"dstPort":       c.DstPort,
			"proto":         c.Proto,
			"count":         c.Count,
			"firstSeen":     rfc3339(c.FirstSeen),
			"lastSeen":      rfc3339(c.LastSeen),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"conns": out})
}

func (a *API) handleHostImageUpdates(w http.ResponseWriter, r *http.Request) {
	st, p := a.scoped(r)
	hostID, ok := parseHostID(w, r.PathValue("id"))
	if !ok {
		return
	}
	if _, ok := a.requireHost(w, r, st, p.OrgID, hostID); !ok {
		return
	}
	ups, err := st.ListImageUpdates(r.Context(), p.OrgID, hostID)
	if err != nil {
		a.log.Error("list image updates", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	nameByID := containerNames(r.Context(), st, p.OrgID, hostID)
	out := make([]map[string]any, 0, len(ups))
	for _, u := range ups {
		out = append(out, map[string]any{
			"containerId":      u.ContainerID,
			"containerName":    nameByID[u.ContainerID],
			"image":            u.Image,
			"runningDigest":    u.RunningDigest,
			"candidateDigest":  u.CandidateDigest,
			"candidateCreated": rfc3339Ptr(u.CandidateCreated),
			"decision":         u.Decision,
			"reason":           u.Reason,
			"decidedAt":        rfc3339(u.DecidedAt),
			"drift":            u.Drift,
			"sourceUrl":        u.SourceURL,
			"version":          u.Version,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"updates": out})
}

func (a *API) handleGetUpdateSettings(w http.ResponseWriter, r *http.Request) {
	st, p := a.scoped(r)
	autoPull, err := st.OrgAutoPull(r.Context(), p.OrgID)
	if err != nil {
		a.log.Error("get auto pull", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"autoPull": autoPull})
}

func (a *API) handlePutUpdateSettings(w http.ResponseWriter, r *http.Request) {
	st, p := a.scoped(r)
	var in struct {
		AutoPull bool `json:"autoPull"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	prev, err := st.OrgAutoPull(r.Context(), p.OrgID)
	if err != nil {
		a.log.Error("get auto pull", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	if err := st.SetOrgAutoPull(r.Context(), p.OrgID, in.AutoPull); err != nil {
		a.log.Error("set auto pull", "err", err)
		writeError(w, http.StatusServiceUnavailable, "try again")
		return
	}
	if prev != in.AutoPull {
		actor := p.UserID
		a.recordAudit(r.Context(), st, audit.Entry{
			OrgID: p.OrgID, At: a.now(), ActorKind: audit.ActorUser, ActorID: &actor,
			Trigger: auditTrigger(p), ActionKind: audit.ActionSettingChange,
			Target: "update_settings", Result: "ok",
			Detail: map[string]any{"auto_pull": in.AutoPull, "prev_auto_pull": prev},
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"autoPull": in.AutoPull})
}

// knownExploitedIDs joins finding vulnerability ids to the global catalogue.
// An id that is not a CVE id is absent and therefore false.
func knownExploitedIDs(ctx context.Context, st *store.Store, views []store.ContainerScanView) (map[string]bool, error) {
	seen := map[string]struct{}{}
	var ids []string
	for _, v := range views {
		for _, f := range v.Findings {
			if _, ok := seen[f.VulnID]; ok {
				continue
			}
			seen[f.VulnID] = struct{}{}
			ids = append(ids, f.VulnID)
		}
	}
	if len(ids) == 0 {
		return map[string]bool{}, nil
	}
	return st.KnownExploited(ctx, ids)
}

func containerNames(ctx context.Context, st *store.Store, orgID, hostID uuid.UUID) map[string]string {
	out := map[string]string{}
	cs, err := st.ListContainers(ctx, orgID, hostID)
	if err != nil {
		return out
	}
	for _, c := range cs {
		out[c.ContainerID] = c.Name
	}
	return out
}

// commandSender returns the agent command sender (forced scans reuse deploy delivery).
func (a *API) commandSender() deploys.Sender {
	if a.cfg.Sender != nil {
		return a.cfg.Sender
	}
	if a.cfg.Deploys != nil {
		return a.cfg.Deploys.Sender
	}
	return nil
}

func (a *API) allowScan(key string) bool {
	a.scanMu.Lock()
	defer a.scanMu.Unlock()
	if a.scanLast == nil {
		a.scanLast = map[string]time.Time{}
	}
	now := a.now()
	// Evict entries past the rate window so the map cannot grow without bound.
	for k, t := range a.scanLast {
		if now.Sub(t) >= scanRateLimit {
			delete(a.scanLast, k)
		}
	}
	if t, ok := a.scanLast[key]; ok && now.Sub(t) < scanRateLimit {
		return false
	}
	a.scanLast[key] = now
	return true
}

func (a *API) clearScan(key string) {
	a.scanMu.Lock()
	defer a.scanMu.Unlock()
	delete(a.scanLast, key)
}
