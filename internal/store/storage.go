package store

import (
	"context"
	"fmt"
)

// StorageTable is one table of the database and its size on disk, indexes and
// TOAST data included. Partitions are counted under their parent.
type StorageTable struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
}

// StorageStats is how much disk the database uses and which tables take it.
type StorageStats struct {
	DatabaseBytes int64          `json:"databaseBytes"`
	Tables        []StorageTable `json:"tables"`
}

// storageTopN is how many tables StorageStats lists.
const storageTopN = 10

// StorageStats reports the size of the current database and its largest
// tables in the public schema. It is instance-wide, not tenant data: call it
// on the unscoped Store.
func (s *Store) StorageStats(ctx context.Context) (StorageStats, error) {
	var out StorageStats
	if err := s.pool.QueryRow(ctx, `SELECT pg_database_size(current_database())`).Scan(&out.DatabaseBytes); err != nil {
		return StorageStats{}, fmt.Errorf("store: StorageStats: database size: %w", err)
	}

	// Every table of the public schema is mapped to its topmost ancestor
	// (its own root when it has no parent), so a partition's size lands on
	// the parent table it belongs to.
	rows, err := s.pool.Query(ctx, `
		WITH RECURSIVE roots AS (
			SELECT c.oid AS rel, c.oid AS root
			FROM pg_class c
			JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = 'public'
			  AND c.relkind IN ('r', 'p')
			  AND NOT EXISTS (SELECT 1 FROM pg_inherits i WHERE i.inhrelid = c.oid)
			UNION ALL
			SELECT i.inhrelid, r.root
			FROM roots r
			JOIN pg_inherits i ON i.inhparent = r.rel
		),
		sizes AS (
			SELECT r.root, sum(pg_total_relation_size(r.rel))::bigint AS bytes
			FROM roots r
			GROUP BY r.root
		)
		SELECT c.relname, s.bytes
		FROM sizes s
		JOIN pg_class c ON c.oid = s.root
		ORDER BY s.bytes DESC, c.relname
		LIMIT $1`, storageTopN)
	if err != nil {
		return StorageStats{}, fmt.Errorf("store: StorageStats: tables: %w", err)
	}
	defer rows.Close()
	out.Tables = []StorageTable{}
	for rows.Next() {
		var t StorageTable
		if err := rows.Scan(&t.Name, &t.Bytes); err != nil {
			return StorageStats{}, fmt.Errorf("store: StorageStats: %w", err)
		}
		out.Tables = append(out.Tables, t)
	}
	if err := rows.Err(); err != nil {
		return StorageStats{}, fmt.Errorf("store: StorageStats: %w", err)
	}
	return out, nil
}
