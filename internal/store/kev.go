package store

import (
	"context"
	"fmt"
	"regexp"
	"time"
)

// KEVEntry is one row of the known-exploited catalogue.
// UpdatedAt of the stored rows is the time of the last successful load.
type KEVEntry struct {
	CVEID     string
	DateAdded time.Time
}

// kevShrinkFloor is the size from which a replacement that keeps less than
// half of the rows is refused. The real catalogue has well over a thousand.
const kevShrinkFloor = 100

// Same shape as the catalogue check in internal/vuln/kev. A row that fails it
// is refused before the table is touched.
var kevCVEID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// ReplaceKEV replaces the catalogue in one transaction. An empty list is
// refused so a bad file cannot wipe the table. Any error leaves the previous
// rows in place.
func (s *Store) ReplaceKEV(ctx context.Context, entries []KEVEntry) error {
	if len(entries) == 0 {
		return fmt.Errorf("store: ReplaceKEV: refusing empty catalogue")
	}
	ids := make([]string, len(entries))
	dates := make([]string, len(entries))
	for i, e := range entries {
		if !kevCVEID.MatchString(e.CVEID) || e.DateAdded.IsZero() {
			return fmt.Errorf("store: ReplaceKEV: invalid entry")
		}
		ids[i] = e.CVEID
		dates[i] = e.DateAdded.UTC().Format("2006-01-02")
	}
	now := time.Now().UTC()

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: ReplaceKEV: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	// A cut-off, stale or hostile file can hold a few valid rows. Replacing a
	// large catalogue with it would turn every other CVE into "not exploited",
	// so a big drop is refused and the old catalogue stays.
	var existing int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM kev_entries`).Scan(&existing); err != nil {
		return fmt.Errorf("store: ReplaceKEV: %w", err)
	}
	if existing >= kevShrinkFloor && len(entries) < existing/2 {
		return fmt.Errorf("store: ReplaceKEV: refusing to shrink the catalogue from %d to %d entries", existing, len(entries))
	}

	if _, err := tx.Exec(ctx, `DELETE FROM kev_entries`); err != nil {
		return fmt.Errorf("store: ReplaceKEV: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO kev_entries (cve_id, date_added, updated_at)
		SELECT cve_id, date_added::date, $3
		FROM unnest($1::text[], $2::text[]) AS t(cve_id, date_added)`,
		ids, dates, now); err != nil {
		return fmt.Errorf("store: ReplaceKEV: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: ReplaceKEV: %w", err)
	}
	return nil
}

// KEVLoaded reports whether a catalogue has been loaded. Without one nothing
// is known about any id, and callers must not read "not in the catalogue"
// into it.
func (s *Store) KEVLoaded(ctx context.Context) (bool, error) {
	var loaded bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM kev_entries)`).Scan(&loaded); err != nil {
		return false, fmt.Errorf("store: KEVLoaded: %w", err)
	}
	return loaded, nil
}

// KnownExploited reports which of ids are in the catalogue. An id that is
// not a CVE id is simply absent. The catalogue is global: the result does
// not depend on the organisation.
func (s *Store) KnownExploited(ctx context.Context, ids []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT k.cve_id
		FROM unnest($1::text[]) AS ids(cve_id)
		JOIN kev_entries k ON k.cve_id = ids.cve_id`, ids)
	if err != nil {
		return nil, fmt.Errorf("store: KnownExploited: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("store: KnownExploited: %w", err)
		}
		out[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: KnownExploited: %w", err)
	}
	return out, nil
}
