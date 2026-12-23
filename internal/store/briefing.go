package store

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/alexseymer/haetae/internal/changes"
)

// BriefingLeaseTTL is how long an exclusive enqueue lease lasts.
const BriefingLeaseTTL = 5 * time.Minute

// BriefingOrg is an organisation with its briefing schedule settings.
type BriefingOrg struct {
	OrgID        uuid.UUID
	TimeZone     string
	BriefingHour int
}

// BriefingItem is one open incident or firing alert for the daily briefing.
type BriefingItem struct {
	Severity string
	Title    string
	HostName string
	Kind     string    // incident | alert
	At       time.Time // opened_at / last_at for severity-then-recency ordering
}

// changeSummaryRunes caps the change summary of one Host in the Briefing.
const changeSummaryRunes = 140

// HostChanges is the change report of one Host since its last snapshot.
type HostChanges struct {
	Host     string
	Count    int    // all changes of the Host
	Deployed int    // the changes caused by a Haetae deploy
	Summary  string // one line, at most changeSummaryRunes runes
}

// BriefingFacts is the snapshot Compose turns into briefing text.
type BriefingFacts struct {
	Hosts       int
	Online      int
	Containers  map[string]int // Docker state → count (current, not removed)
	Items       []BriefingItem // open incidents and firing alerts since the cutoff
	Changes     []HostChanges  // Hosts with changes since their newest snapshot; quiet Hosts are left out
	AutoUpdates int            // healthy policy runs since the cutoff
}

// BriefingOrgs returns every organisation with its time zone and briefing hour.
// Missing org_settings rows use the migration defaults (UTC, hour 8).
func (s *Store) BriefingOrgs(ctx context.Context) ([]BriefingOrg, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT o.id,
			COALESCE(s.time_zone, 'UTC'),
			COALESCE(s.briefing_hour, 8)
		FROM orgs o
		LEFT JOIN org_settings s ON s.org_id = o.id
		ORDER BY o.created_at ASC, o.id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: BriefingOrgs: %w", err)
	}
	defer rows.Close()

	var out []BriefingOrg
	for rows.Next() {
		var o BriefingOrg
		if err := rows.Scan(&o.OrgID, &o.TimeZone, &o.BriefingHour); err != nil {
			return nil, fmt.Errorf("store: BriefingOrgs: %w", err)
		}
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: BriefingOrgs: %w", err)
	}
	return out, nil
}

// BriefingFacts returns host/container counts and open incidents plus firing
// alerts with last_at >= since for orgID. Host names come from the hosts table.
//
// Open incidents are always included regardless of age: an unresolved incident
// remains relevant to the daily briefing. Resolved incidents and firing alerts
// are limited to the since window. Callers should order by severity then
// recency (At) and cap item lines.
func (s *Store) BriefingFacts(ctx context.Context, orgID uuid.UUID, since time.Time) (BriefingFacts, error) {
	var f BriefingFacts
	f.Containers = map[string]int{}

	err := s.pool.QueryRow(ctx, `
		SELECT count(*), count(*) FILTER (WHERE connected)
		FROM hosts
		WHERE org_id = $1 AND revoked_at IS NULL`,
		orgID,
	).Scan(&f.Hosts, &f.Online)
	if err != nil {
		return BriefingFacts{}, fmt.Errorf("store: BriefingFacts hosts: %w", err)
	}

	crows, err := s.pool.Query(ctx, `
		SELECT state, count(*)
		FROM containers
		WHERE org_id = $1 AND removed_at IS NULL
		GROUP BY state`,
		orgID,
	)
	if err != nil {
		return BriefingFacts{}, fmt.Errorf("store: BriefingFacts containers: %w", err)
	}
	defer crows.Close()
	for crows.Next() {
		var state string
		var n int
		if err := crows.Scan(&state, &n); err != nil {
			return BriefingFacts{}, fmt.Errorf("store: BriefingFacts containers: %w", err)
		}
		f.Containers[state] = n
	}
	if err := crows.Err(); err != nil {
		return BriefingFacts{}, fmt.Errorf("store: BriefingFacts containers: %w", err)
	}

	// Open incidents are always included (intentional: unresolved stays relevant);
	// resolved ones only if updated within the 24h window (since).
	irows, err := s.pool.Query(ctx, `
		SELECT i.severity, i.title, h.name, i.opened_at
		FROM incidents i
		JOIN hosts h ON h.id = i.host_id AND h.revoked_at IS NULL
		WHERE i.org_id = $1 AND (
			i.state = 'open'
			OR (i.state = 'resolved' AND i.updated_at >= $2)
		)
		ORDER BY
			CASE i.severity
				WHEN 'critical' THEN 4
				WHEN 'high' THEN 3
				WHEN 'medium' THEN 2
				WHEN 'low' THEN 1
				ELSE 0
			END DESC,
			i.opened_at DESC`,
		orgID, since,
	)
	if err != nil {
		return BriefingFacts{}, fmt.Errorf("store: BriefingFacts incidents: %w", err)
	}
	defer irows.Close()
	for irows.Next() {
		var it BriefingItem
		if err := irows.Scan(&it.Severity, &it.Title, &it.HostName, &it.At); err != nil {
			return BriefingFacts{}, fmt.Errorf("store: BriefingFacts incidents: %w", err)
		}
		it.Kind = "incident"
		f.Items = append(f.Items, it)
	}
	if err := irows.Err(); err != nil {
		return BriefingFacts{}, fmt.Errorf("store: BriefingFacts incidents: %w", err)
	}

	arows, err := s.pool.Query(ctx, `
		SELECT a.severity, a.summary, h.name, a.last_at
		FROM alerts a
		JOIN hosts h ON h.id = a.host_id AND h.revoked_at IS NULL
		WHERE a.org_id = $1 AND a.state = 'firing' AND a.last_at >= $2
		ORDER BY
			CASE a.severity
				WHEN 'critical' THEN 4
				WHEN 'high' THEN 3
				WHEN 'medium' THEN 2
				WHEN 'low' THEN 1
				ELSE 0
			END DESC,
			a.last_at DESC`,
		orgID, since,
	)
	if err != nil {
		return BriefingFacts{}, fmt.Errorf("store: BriefingFacts alerts: %w", err)
	}
	defer arows.Close()
	for arows.Next() {
		var it BriefingItem
		if err := arows.Scan(&it.Severity, &it.Title, &it.HostName, &it.At); err != nil {
			return BriefingFacts{}, fmt.Errorf("store: BriefingFacts alerts: %w", err)
		}
		it.Kind = "alert"
		f.Items = append(f.Items, it)
	}
	if err := arows.Err(); err != nil {
		return BriefingFacts{}, fmt.Errorf("store: BriefingFacts alerts: %w", err)
	}

	n, err := s.CountPolicyUpdates(ctx, orgID, since)
	if err != nil {
		// An extra, like the change report: the Briefing goes out without it.
		slog.Warn("briefing: automatic updates unavailable", "err", err)
	}
	f.AutoUpdates = n

	// The change report is an extra: a failure there must not stop the Briefing.
	if err := s.briefingChanges(ctx, orgID, &f); err != nil {
		slog.Warn("briefing: change report unavailable", "err", err)
		f.Changes = nil
	}
	return f, nil
}

// briefingChanges fills f.Changes: for each active Host with a stored snapshot,
// the newest snapshot against one built now. Hosts without changes are left out.
func (s *Store) briefingChanges(ctx context.Context, orgID uuid.UUID, f *BriefingFacts) error {
	type host struct {
		id   uuid.UUID
		name string
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, name FROM hosts
		WHERE org_id = $1 AND revoked_at IS NULL
		ORDER BY name, id`,
		orgID,
	)
	if err != nil {
		return fmt.Errorf("store: BriefingFacts change hosts: %w", err)
	}
	var hosts []host
	for rows.Next() {
		var h host
		if err := rows.Scan(&h.id, &h.name); err != nil {
			rows.Close()
			return fmt.Errorf("store: BriefingFacts change hosts: %w", err)
		}
		hosts = append(hosts, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("store: BriefingFacts change hosts: %w", err)
	}

	now := time.Now().UTC()
	for _, h := range hosts {
		prev, found, err := s.HostSnapshotBefore(ctx, orgID, h.id, now)
		if err != nil {
			return fmt.Errorf("store: BriefingFacts changes: %w", err)
		}
		if !found {
			continue
		}
		cur, err := s.BuildHostSnapshot(ctx, orgID, h.id, now)
		if err != nil {
			return fmt.Errorf("store: BriefingFacts changes: %w", err)
		}
		deploys, err := s.DeployWindows(ctx, orgID, h.id, prev.TakenAt, now)
		if err != nil {
			return fmt.Errorf("store: BriefingFacts changes: %w", err)
		}
		cs := changes.Compute(prev, cur, deploys)
		if len(cs) == 0 {
			continue
		}
		hc := HostChanges{Host: h.name, Count: len(cs), Summary: changes.Summary(h.name, cs, changeSummaryRunes)}
		for _, c := range cs {
			if c.Deployed {
				hc.Deployed++
			}
		}
		f.Changes = append(f.Changes, hc)
	}
	return nil
}

// BriefingTryClaim inserts (org_id, local_date) with an exclusive enqueue lease.
// It returns true when this caller won the insert (ON CONFLICT DO NOTHING).
// localDate's calendar day in UTC is stored as the PostgreSQL date.
func (s *Store) BriefingTryClaim(ctx context.Context, orgID uuid.UUID, localDate time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO briefings (org_id, local_date, lease_until)
		VALUES ($1, $2::date, now() + ($3 * interval '1 second'))
		ON CONFLICT DO NOTHING`,
		orgID, localDate.UTC().Format("2006-01-02"), BriefingLeaseTTL.Seconds(),
	)
	if err != nil {
		return false, fmt.Errorf("store: BriefingTryClaim: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// BriefingReclaimUnenqueued takes an exclusive enqueue lease on a claim whose
// enqueued_at is still NULL and whose prior lease has expired (or was never set).
// Returns true only for the winner of the atomic UPDATE … RETURNING.
func (s *Store) BriefingReclaimUnenqueued(ctx context.Context, orgID uuid.UUID, localDate time.Time) (bool, error) {
	var got uuid.UUID
	err := s.pool.QueryRow(ctx, `
		UPDATE briefings
		SET lease_until = now() + ($3 * interval '1 second')
		WHERE org_id = $1 AND local_date = $2::date
		  AND enqueued_at IS NULL
		  AND (lease_until IS NULL OR lease_until < now())
		RETURNING org_id`,
		orgID, localDate.UTC().Format("2006-01-02"), BriefingLeaseTTL.Seconds(),
	).Scan(&got)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("store: BriefingReclaimUnenqueued: %w", err)
	}
	return true, nil
}

// BriefingMarkEnqueued records that the briefing message was enqueued.
func (s *Store) BriefingMarkEnqueued(ctx context.Context, orgID uuid.UUID, localDate time.Time) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE briefings SET enqueued_at = now(), lease_until = NULL
		WHERE org_id = $1 AND local_date = $2::date AND enqueued_at IS NULL`,
		orgID, localDate.UTC().Format("2006-01-02"),
	)
	if err != nil {
		return fmt.Errorf("store: BriefingMarkEnqueued: %w", err)
	}
	if tag.RowsAffected() == 0 {
		// Already marked or missing — not an error for idempotent callers.
		return nil
	}
	return nil
}

// BriefingReleaseLease clears an exclusive enqueue lease so another tick can retry
// after a failed enqueue (without deleting the claim when preferred). Prefer
// BriefingDelete when the claim should be fully retried via TryClaim.
func (s *Store) BriefingReleaseLease(ctx context.Context, orgID uuid.UUID, localDate time.Time) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE briefings SET lease_until = NULL
		WHERE org_id = $1 AND local_date = $2::date AND enqueued_at IS NULL`,
		orgID, localDate.UTC().Format("2006-01-02"),
	)
	if err != nil {
		return fmt.Errorf("store: BriefingReleaseLease: %w", err)
	}
	return nil
}

// BriefingDelete removes a claim so a failed enqueue can be retried.
func (s *Store) BriefingDelete(ctx context.Context, orgID uuid.UUID, localDate time.Time) error {
	_, err := s.pool.Exec(ctx, `
		DELETE FROM briefings
		WHERE org_id = $1 AND local_date = $2::date`,
		orgID, localDate.UTC().Format("2006-01-02"),
	)
	if err != nil {
		return fmt.Errorf("store: BriefingDelete: %w", err)
	}
	return nil
}
