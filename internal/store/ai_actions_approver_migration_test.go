//go:build integration

package store_test

import (
	"context"
	"strings"
	"testing"

	"github.com/alexseymer/haetae/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestAIActionsApproverMigrationKeepsNullAndListable(t *testing.T) {
	// Apply migrations through 0015, seed an ai_actions row, apply 0016, and
	// assert existing rows keep a NULL approver and stay readable via ListActions.
	admin := mustAdminURL(t)
	ctx := context.Background()
	adminPool, err := pgxpool.New(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	defer adminPool.Close()

	dbName := "haetae_approver_mig_" + strings.ReplaceAll(uuid.New().String(), "-", "")[:16]
	if _, err := adminPool.Exec(ctx, `CREATE DATABASE `+quoteIdentMig(dbName)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = adminPool.Exec(context.Background(), `DROP DATABASE IF EXISTS `+quoteIdentMig(dbName)+` WITH (FORCE)`)
	})

	dbURL := withDBMig(t, admin, dbName)
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	migDir := migrationsDir(t)
	applyUpTo(t, pool, migDir, 15)

	var orgID uuid.UUID
	hostID := uuid.New()
	if err := pool.QueryRow(ctx, `INSERT INTO orgs (name) VALUES ('approver-mig') RETURNING id`).Scan(&orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO hosts (id, org_id, name, cert_serial) VALUES ($1, $2, 'h1', 'serial-mig')`,
		hostID, orgID); err != nil {
		t.Fatal(err)
	}
	var actionID uuid.UUID
	if err := pool.QueryRow(ctx, `
		INSERT INTO ai_actions (org_id, host_id, container_id, kind, level, origin, outcome, reason)
		VALUES ($1, $2, 'c1', 'restart_container', 'suggest', 'proposed', 'awaiting_approval', 'seed')
		RETURNING id`, orgID, hostID).Scan(&actionID); err != nil {
		t.Fatal(err)
	}

	applyOne(t, pool, migDir, 16)

	var by *uuid.UUID
	var at *string
	if err := pool.QueryRow(ctx, `
		SELECT approved_by, approved_at::text FROM ai_actions WHERE id = $1`, actionID,
	).Scan(&by, &at); err != nil {
		t.Fatal(err)
	}
	if by != nil || at != nil {
		t.Fatalf("pre-migration row got approver by=%v at=%v", by, at)
	}

	s, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	list, err := s.ListActions(ctx, orgID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ID != actionID {
		t.Fatalf("ListActions = %+v", list)
	}
	if list[0].ApprovedBy != nil || list[0].ApprovedAt != nil {
		t.Fatalf("list showed approver on legacy row: %+v", list[0])
	}
}
