package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// FindingCounts are the open Findings of a Host per severity, and the Findings
// that an accepted risk covers (Accepted, not counted in the severities).
// Negligible Findings are counted as Unknown, as the vulnerabilities view does.
type FindingCounts struct {
	Critical int
	High     int
	Medium   int
	Low      int
	Unknown  int
	Accepted int
}

// FindingCountsDay is one day of a Host's Finding history.
type FindingCountsDay struct {
	Day    time.Time
	Counts FindingCounts
}

// HostFindingCounts counts the Findings of a Host's current containers per
// severity. A Finding that set covers is counted as Accepted instead. Works on
// the owner pool and on a scoped store, since the organisation is in the query.
func (s *Store) HostFindingCounts(ctx context.Context, orgID, hostID uuid.UUID, set ExceptionSet) (FindingCounts, error) {
	findings, err := s.ListFindingsForHost(ctx, orgID, hostID)
	if err != nil {
		return FindingCounts{}, fmt.Errorf("store: HostFindingCounts: %w", err)
	}
	var c FindingCounts
	for _, f := range findings {
		if _, ok := set.Covers(f.VulnID, f.ImageID, hostID); ok {
			c.Accepted++
			continue
		}
		switch f.Severity {
		case "critical":
			c.Critical++
		case "high":
			c.High++
		case "medium":
			c.Medium++
		case "low":
			c.Low++
		default:
			c.Unknown++
		}
	}
	return c, nil
}

// RecordFindingCounts stores the counts of a Host for the UTC day of day,
// replacing the row of that day if there is one. Run it on a ForOrg store or
// on the owner pool with the organisation's id.
func (s *Store) RecordFindingCounts(ctx context.Context, orgID, hostID uuid.UUID, day time.Time, c FindingCounts) error {
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO finding_counts_daily (org_id, host_id, day, critical, high, medium, low, unknown, accepted)
		VALUES ($1, $2, $3::date, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (host_id, day) DO UPDATE SET
			critical = EXCLUDED.critical, high = EXCLUDED.high, medium = EXCLUDED.medium,
			low = EXCLUDED.low, unknown = EXCLUDED.unknown, accepted = EXCLUDED.accepted`,
		orgID, hostID, day.UTC().Format("2006-01-02"),
		c.Critical, c.High, c.Medium, c.Low, c.Unknown, c.Accepted,
	); err != nil {
		return fmt.Errorf("store: RecordFindingCounts: %w", err)
	}
	return nil
}

// FindingHistory returns the counts of a Host for every day from since (a UTC
// day) to today, oldest first. Days without a row are left out.
func (s *Store) FindingHistory(ctx context.Context, orgID, hostID uuid.UUID, since time.Time) ([]FindingCountsDay, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT day, critical, high, medium, low, unknown, accepted
		FROM finding_counts_daily
		WHERE org_id = $1 AND host_id = $2 AND day >= $3::date
		ORDER BY day`,
		orgID, hostID, since.UTC().Format("2006-01-02"),
	)
	if err != nil {
		return nil, fmt.Errorf("store: FindingHistory: %w", err)
	}
	defer rows.Close()
	out := []FindingCountsDay{}
	for rows.Next() {
		var d FindingCountsDay
		if err := rows.Scan(&d.Day, &d.Counts.Critical, &d.Counts.High, &d.Counts.Medium,
			&d.Counts.Low, &d.Counts.Unknown, &d.Counts.Accepted); err != nil {
			return nil, fmt.Errorf("store: FindingHistory: %w", err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: FindingHistory: %w", err)
	}
	return out, nil
}

// PruneFindingCounts deletes the rows of days before the UTC day of olderThan
// and returns how many it removed. Owner pool only: the restricted role has no
// DELETE grant.
func (s *Store) PruneFindingCounts(ctx context.Context, olderThan time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM finding_counts_daily WHERE day < $1::date`,
		olderThan.UTC().Format("2006-01-02"))
	if err != nil {
		return 0, fmt.Errorf("store: PruneFindingCounts: %w", err)
	}
	return tag.RowsAffected(), nil
}
