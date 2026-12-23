package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Misconfig is one host security finding.
type Misconfig struct {
	OrgID       uuid.UUID
	HostID      uuid.UUID
	ContainerID string
	Kind        string
	Severity    string
	Detail      string
	FirstSeen   time.Time
	LastSeen    time.Time
	ResolvedAt  *time.Time
}

// HostSecurity is the conntrack monitoring state for a host.
type HostSecurity struct {
	HostID          uuid.UUID
	OrgID           uuid.UUID
	ConntrackState  string
	ConntrackReason string
	NotMonitored    []string
	UpdatedAt       time.Time
}

// OutboundConn is one aggregated outbound destination.
type OutboundConn struct {
	OrgID       uuid.UUID
	HostID      uuid.UUID
	ContainerID string
	DstIP       string
	DstPort     int
	Proto       string
	FirstSeen   time.Time
	LastSeen    time.Time
	Count       int64
}

// Drift values of ImageUpdate: whether the running tag still points at the
// running digest. Unknown is never same.
const (
	DriftSame    = "same"
	DriftChanged = "changed"
	DriftTagGone = "tag_gone"
	DriftUnknown = "unknown"
)

// ImageUpdate is the server's decision for one container's image.
type ImageUpdate struct {
	OrgID            uuid.UUID
	HostID           uuid.UUID
	ContainerID      string
	Image            string
	RunningDigest    string
	CandidateDigest  string
	CandidateCreated *time.Time
	// Drift is one of the Drift values; "" is stored as DriftUnknown.
	Drift string
	// CandidateFirstSeen is when the server first saw CandidateDigest; set by
	// UpsertImageUpdate (kept while the digest is unchanged, reset on change).
	CandidateFirstSeen *time.Time
	Decision           string
	Reason             string
	DecidedAt          time.Time
	// Pull bookkeeping (see MarkImagePull).
	PulledDigest      string
	PulledAt          *time.Time
	PullAttemptDigest string
	PullAttemptedAt   *time.Time
	// SourceURL is the candidate's org.opencontainers.image.source label.
	// Empty unless it is an https URL with a host and no userinfo.
	SourceURL string
	// Version is the candidate's org.opencontainers.image.version label.
	Version string
}

const imageUpdateCols = `org_id, host_id, container_id, image, running_digest, candidate_digest,
	candidate_created, candidate_first_seen, decision, reason, decided_at,
	pulled_digest, pulled_at, pull_attempt_digest, pull_attempted_at, drift,
	COALESCE(source_url, ''), COALESCE(version, '')`

func scanImageUpdate(row pgx.Row) (ImageUpdate, error) {
	var u ImageUpdate
	err := row.Scan(&u.OrgID, &u.HostID, &u.ContainerID, &u.Image, &u.RunningDigest, &u.CandidateDigest,
		&u.CandidateCreated, &u.CandidateFirstSeen, &u.Decision, &u.Reason, &u.DecidedAt,
		&u.PulledDigest, &u.PulledAt, &u.PullAttemptDigest, &u.PullAttemptedAt, &u.Drift,
		&u.SourceURL, &u.Version)
	return u, err
}

// maxChangelogBytes is the cap for a candidate source URL or version.
const maxChangelogBytes = 300

// SanitizeChangelog applies the server's checks to agent-supplied OCI labels.
// An invalid source is returned empty; the candidate itself is not rejected.
// Each value is cut to at most 300 bytes on a rune boundary.
func SanitizeChangelog(source, version string) (string, string) {
	return sanitizeSourceURL(clipRunes(source, maxChangelogBytes)), cleanLabel(clipRunes(version, maxChangelogBytes))
}

// cleanLabel returns "" for a label with a control character. A registry
// controls these labels, PostgreSQL refuses NUL in text and would fail the
// whole upsert of the candidate, and a newline has no place in a version.
func cleanLabel(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return ""
		}
	}
	return s
}

func sanitizeSourceURL(s string) string {
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || !strings.HasPrefix(s, "https://") || u.User != nil || u.Host == "" || cleanLabel(s) == "" {
		return ""
	}
	return s
}

func clipRunes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

const (
	maxOutboundRowsPerHost = 5000
	OutboundRetentionDays  = 30
)

// ReplaceMisconfigs upserts the current findings (preserving first_seen) and
// sets resolved_at on rows for the host that are absent from ms.
func (s *Store) ReplaceMisconfigs(ctx context.Context, orgID, hostID uuid.UUID, ms []Misconfig) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: ReplaceMisconfigs: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	type key struct{ cid, kind, detail string }
	keep := make([]key, 0, len(ms))
	for _, m := range ms {
		_, err := tx.Exec(ctx, `
			INSERT INTO misconfigs (org_id, host_id, container_id, kind, severity, detail, first_seen, last_seen, resolved_at)
			VALUES ($1,$2,$3,$4,$5,$6,now(),now(),NULL)
			ON CONFLICT (host_id, container_id, kind, detail) DO UPDATE SET
				org_id = EXCLUDED.org_id,
				severity = EXCLUDED.severity,
				last_seen = now(),
				resolved_at = NULL,
				first_seen = misconfigs.first_seen`,
			orgID, hostID, m.ContainerID, m.Kind, m.Severity, m.Detail,
		)
		if err != nil {
			return fmt.Errorf("store: ReplaceMisconfigs: %w", err)
		}
		keep = append(keep, key{m.ContainerID, m.Kind, m.Detail})
	}

	// Mark absent open findings resolved.
	rows, err := tx.Query(ctx, `
		SELECT container_id, kind, detail FROM misconfigs
		WHERE org_id = $1 AND host_id = $2 AND resolved_at IS NULL`, orgID, hostID)
	if err != nil {
		return fmt.Errorf("store: ReplaceMisconfigs: %w", err)
	}
	var toResolve []key
	present := make(map[key]bool, len(keep))
	for _, k := range keep {
		present[k] = true
	}
	for rows.Next() {
		var k key
		if err := rows.Scan(&k.cid, &k.kind, &k.detail); err != nil {
			rows.Close()
			return fmt.Errorf("store: ReplaceMisconfigs: %w", err)
		}
		if !present[k] {
			toResolve = append(toResolve, k)
		}
	}
	rows.Close()
	for _, k := range toResolve {
		_, err := tx.Exec(ctx, `
			UPDATE misconfigs SET resolved_at = now(), last_seen = now()
			WHERE org_id = $1 AND host_id = $2 AND container_id = $3 AND kind = $4 AND detail = $5
			  AND resolved_at IS NULL`,
			orgID, hostID, k.cid, k.kind, k.detail)
		if err != nil {
			return fmt.Errorf("store: ReplaceMisconfigs: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: ReplaceMisconfigs: %w", err)
	}
	return nil
}

// UpsertHostSecurity stores conntrack monitoring state for a host.
func (s *Store) UpsertHostSecurity(ctx context.Context, hs HostSecurity) error {
	notMon, err := json.Marshal(hs.NotMonitored)
	if err != nil {
		return fmt.Errorf("store: UpsertHostSecurity: %w", err)
	}
	if notMon == nil {
		notMon = []byte("[]")
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO host_security (host_id, org_id, conntrack_state, conntrack_reason, not_monitored, updated_at)
		VALUES ($1,$2,$3,$4,$5,now())
		ON CONFLICT (host_id) DO UPDATE SET
			org_id = EXCLUDED.org_id,
			conntrack_state = EXCLUDED.conntrack_state,
			conntrack_reason = EXCLUDED.conntrack_reason,
			not_monitored = EXCLUDED.not_monitored,
			updated_at = now()`,
		hs.HostID, hs.OrgID, hs.ConntrackState, hs.ConntrackReason, notMon,
	)
	if err != nil {
		return fmt.Errorf("store: UpsertHostSecurity: %w", err)
	}
	return nil
}

// UpsertOutbound upserts a batch of outbound rows and trims per-host and age.
func (s *Store) UpsertOutbound(ctx context.Context, orgID, hostID uuid.UUID, conns []OutboundConn) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: UpsertOutbound: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	for _, c := range conns {
		_, err := tx.Exec(ctx, `
			INSERT INTO outbound_conns (org_id, host_id, container_id, dst_ip, dst_port, proto, first_seen, last_seen, count)
			VALUES ($1,$2,$3,$4,$5,$6,now(),now(),$7)
			ON CONFLICT (host_id, container_id, dst_ip, dst_port, proto) DO UPDATE SET
				org_id = EXCLUDED.org_id,
				last_seen = now(),
				count = outbound_conns.count + EXCLUDED.count`,
			orgID, hostID, c.ContainerID, c.DstIP, c.DstPort, c.Proto, c.Count,
		)
		if err != nil {
			return fmt.Errorf("store: UpsertOutbound: %w", err)
		}
	}
	// Bound rows per host: drop oldest last_seen beyond the cap.
	_, err = tx.Exec(ctx, `
		DELETE FROM outbound_conns
		WHERE host_id = $1 AND ctid IN (
			SELECT ctid FROM outbound_conns WHERE host_id = $1
			ORDER BY last_seen DESC OFFSET $2
		)`, hostID, maxOutboundRowsPerHost)
	if err != nil {
		return fmt.Errorf("store: UpsertOutbound: %w", err)
	}
	_, err = tx.Exec(ctx, `
		DELETE FROM outbound_conns
		WHERE host_id = $1 AND last_seen < now() - make_interval(days => $2)`,
		hostID, OutboundRetentionDays)
	if err != nil {
		return fmt.Errorf("store: UpsertOutbound: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: UpsertOutbound: %w", err)
	}
	return nil
}

// PurgeOutboundOlderThan removes outbound rows older than the retention window
// across all hosts (maintenance).
func (s *Store) PurgeOutboundOlderThan(ctx context.Context, days int) (int64, error) {
	if days <= 0 {
		days = OutboundRetentionDays
	}
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM outbound_conns WHERE last_seen < now() - make_interval(days => $1)`, days)
	if err != nil {
		return 0, fmt.Errorf("store: PurgeOutboundOlderThan: %w", err)
	}
	return tag.RowsAffected(), nil
}

// UpsertImageUpdate stores a decision for one container. candidate_first_seen
// is kept while candidate_digest is unchanged and reset to now() when it
// changes; pull bookkeeping is never touched here.
func (s *Store) UpsertImageUpdate(ctx context.Context, u ImageUpdate) error {
	drift := u.Drift
	if drift == "" {
		drift = DriftUnknown
	}
	u.SourceURL, u.Version = SanitizeChangelog(u.SourceURL, u.Version)
	_, err := s.pool.Exec(ctx, `
		INSERT INTO image_updates (
			org_id, host_id, container_id, image, running_digest, candidate_digest,
			candidate_created, candidate_first_seen, decision, reason, decided_at, drift,
			source_url, version
		) VALUES ($1,$2,$3,$4,$5,$6,$7, CASE WHEN $6 = '' THEN NULL ELSE now() END, $8,$9,now(),$10,$11,$12)
		ON CONFLICT (host_id, container_id) DO UPDATE SET
			org_id = EXCLUDED.org_id,
			image = EXCLUDED.image,
			running_digest = EXCLUDED.running_digest,
			candidate_first_seen = CASE
				WHEN EXCLUDED.candidate_digest = '' THEN NULL
				WHEN image_updates.candidate_digest = EXCLUDED.candidate_digest
					AND image_updates.candidate_first_seen IS NOT NULL
					THEN image_updates.candidate_first_seen
				ELSE now() END,
			candidate_digest = EXCLUDED.candidate_digest,
			candidate_created = EXCLUDED.candidate_created,
			decision = EXCLUDED.decision,
			reason = EXCLUDED.reason,
			decided_at = now(),
			drift = EXCLUDED.drift,
			source_url = EXCLUDED.source_url,
			version = EXCLUDED.version`,
		u.OrgID, u.HostID, u.ContainerID, u.Image, u.RunningDigest, u.CandidateDigest,
		u.CandidateCreated, u.Decision, u.Reason, drift, u.SourceURL, u.Version,
	)
	if err != nil {
		return fmt.Errorf("store: UpsertImageUpdate: %w", err)
	}
	return nil
}

// GetImageUpdate returns the stored decision for a container, or ErrNotFound.
func (s *Store) GetImageUpdate(ctx context.Context, orgID, hostID uuid.UUID, containerID string) (ImageUpdate, error) {
	u, err := scanImageUpdate(s.pool.QueryRow(ctx, `SELECT `+imageUpdateCols+`
		FROM image_updates WHERE org_id = $1 AND host_id = $2 AND container_id = $3`,
		orgID, hostID, containerID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ImageUpdate{}, ErrNotFound
		}
		return ImageUpdate{}, fmt.Errorf("store: GetImageUpdate: %w", err)
	}
	return u, nil
}

// MarkImagePull records a PullImage attempt for digest. When ok, the digest
// is also recorded as pulled so the loop never sends it again.
func (s *Store) MarkImagePull(ctx context.Context, orgID, hostID uuid.UUID, containerID, digest string, ok bool) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE image_updates SET
			pull_attempt_digest = $4,
			pull_attempted_at = now(),
			pulled_digest = CASE WHEN $5 THEN $4 ELSE pulled_digest END,
			pulled_at = CASE WHEN $5 THEN now() ELSE pulled_at END
		WHERE org_id = $1 AND host_id = $2 AND container_id = $3`,
		orgID, hostID, containerID, digest, ok)
	if err != nil {
		return fmt.Errorf("store: MarkImagePull: %w", err)
	}
	return nil
}

// ListMisconfigs returns findings for a host (org-scoped). openOnly skips resolved.
func (s *Store) ListMisconfigs(ctx context.Context, orgID, hostID uuid.UUID, openOnly bool) ([]Misconfig, error) {
	q := `
		SELECT org_id, host_id, container_id, kind, severity, detail, first_seen, last_seen, resolved_at
		FROM misconfigs WHERE org_id = $1 AND host_id = $2`
	if openOnly {
		q += ` AND resolved_at IS NULL`
	}
	q += ` ORDER BY ` + severityRank("severity") + `, first_seen ASC`
	rows, err := s.pool.Query(ctx, q, orgID, hostID)
	if err != nil {
		return nil, fmt.Errorf("store: ListMisconfigs: %w", err)
	}
	defer rows.Close()
	var out []Misconfig
	for rows.Next() {
		var m Misconfig
		if err := rows.Scan(&m.OrgID, &m.HostID, &m.ContainerID, &m.Kind, &m.Severity, &m.Detail,
			&m.FirstSeen, &m.LastSeen, &m.ResolvedAt); err != nil {
			return nil, fmt.Errorf("store: ListMisconfigs: %w", err)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// GetHostSecurity returns conntrack state for a host.
func (s *Store) GetHostSecurity(ctx context.Context, orgID, hostID uuid.UUID) (HostSecurity, error) {
	var hs HostSecurity
	var raw []byte
	err := s.pool.QueryRow(ctx, `
		SELECT host_id, org_id, conntrack_state, conntrack_reason, not_monitored, updated_at
		FROM host_security WHERE org_id = $1 AND host_id = $2`, orgID, hostID,
	).Scan(&hs.HostID, &hs.OrgID, &hs.ConntrackState, &hs.ConntrackReason, &raw, &hs.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return HostSecurity{}, ErrNotFound
		}
		return HostSecurity{}, fmt.Errorf("store: GetHostSecurity: %w", err)
	}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &hs.NotMonitored)
	}
	return hs, nil
}

// ListOutbound returns recent outbound rows for a host.
func (s *Store) ListOutbound(ctx context.Context, orgID, hostID uuid.UUID, limit int) ([]OutboundConn, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx, `
		SELECT org_id, host_id, container_id, dst_ip, dst_port, proto, first_seen, last_seen, count
		FROM outbound_conns WHERE org_id = $1 AND host_id = $2
		ORDER BY last_seen DESC LIMIT $3`, orgID, hostID, limit)
	if err != nil {
		return nil, fmt.Errorf("store: ListOutbound: %w", err)
	}
	defer rows.Close()
	var out []OutboundConn
	for rows.Next() {
		var c OutboundConn
		if err := rows.Scan(&c.OrgID, &c.HostID, &c.ContainerID, &c.DstIP, &c.DstPort, &c.Proto,
			&c.FirstSeen, &c.LastSeen, &c.Count); err != nil {
			return nil, fmt.Errorf("store: ListOutbound: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// liveContainer keeps decisions of containers that still exist. A container
// that was replaced keeps its row in image_updates, but nothing can be updated
// there any more.
const liveContainer = ` AND EXISTS (
	SELECT 1 FROM containers c
	WHERE c.org_id = image_updates.org_id AND c.host_id = image_updates.host_id
	  AND c.container_id = image_updates.container_id AND c.removed_at IS NULL)`

// ListImageUpdates returns the image update decisions for the containers that
// exist on a host.
func (s *Store) ListImageUpdates(ctx context.Context, orgID, hostID uuid.UUID) ([]ImageUpdate, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+imageUpdateCols+`
		FROM image_updates WHERE org_id = $1 AND host_id = $2`+liveContainer+`
		ORDER BY decided_at DESC`, orgID, hostID)
	if err != nil {
		return nil, fmt.Errorf("store: ListImageUpdates: %w", err)
	}
	defer rows.Close()
	var out []ImageUpdate
	for rows.Next() {
		u, err := scanImageUpdate(rows)
		if err != nil {
			return nil, fmt.Errorf("store: ListImageUpdates: %w", err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// ListImageUpdatesByDecision returns updates matching decision across an org,
// for containers that exist.
func (s *Store) ListImageUpdatesByDecision(ctx context.Context, orgID uuid.UUID, decisions []string) ([]ImageUpdate, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+imageUpdateCols+`
		FROM image_updates WHERE org_id = $1 AND decision = ANY($2)`+liveContainer+`
		ORDER BY decided_at ASC`, orgID, decisions)
	if err != nil {
		return nil, fmt.Errorf("store: ListImageUpdatesByDecision: %w", err)
	}
	defer rows.Close()
	var out []ImageUpdate
	for rows.Next() {
		u, err := scanImageUpdate(rows)
		if err != nil {
			return nil, fmt.Errorf("store: ListImageUpdatesByDecision: %w", err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// OrgAutoPull returns org_settings.auto_pull (false when no row).
func (s *Store) OrgAutoPull(ctx context.Context, orgID uuid.UUID) (bool, error) {
	var v bool
	err := s.pool.QueryRow(ctx, `SELECT auto_pull FROM org_settings WHERE org_id = $1`, orgID).Scan(&v)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("store: OrgAutoPull: %w", err)
	}
	return v, nil
}

// SetOrgAutoPull sets auto_pull for tests and the updates loop.
func (s *Store) SetOrgAutoPull(ctx context.Context, orgID uuid.UUID, autoPull bool) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO org_settings (org_id, auto_pull) VALUES ($1, $2)
		ON CONFLICT (org_id) DO UPDATE SET auto_pull = EXCLUDED.auto_pull, updated_at = now()`,
		orgID, autoPull)
	if err != nil {
		return fmt.Errorf("store: SetOrgAutoPull: %w", err)
	}
	return nil
}

// ContainerBelongs reports whether containerID is currently on the host.
// Empty containerID is allowed (host-level findings such as cert_expiring).
func (s *Store) ContainerBelongs(ctx context.Context, orgID, hostID uuid.UUID, containerID string) (bool, error) {
	return s.ContainerBelongsToHost(ctx, orgID, hostID, containerID)
}
