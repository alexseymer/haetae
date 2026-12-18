//go:build integration

package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/store"
)

func TestUpdateRunsCRUDIdempotencyAndTerminal(t *testing.T) {
	o := seedTwoOrgs(t)
	ctx := context.Background()
	s := o.s
	actor := uuid.New()

	first, created, err := s.CreateUpdateRun(ctx, store.UpdateRun{
		OrgID: o.orgA.ID, HostID: o.hostA.ID, ContainerID: "web",
		ImageRef: "nginx:1", FromDigest: "sha256:from", ToDigest: "sha256:to",
		StartedBy: &actor, Trigger: store.UpdateTriggerUI,
	})
	if err != nil || !created {
		t.Fatalf("create: %+v created=%v err=%v", first, created, err)
	}
	if first.Status != store.UpdatePending || first.FromDigest != "sha256:from" || first.ToDigest != "sha256:to" {
		t.Fatalf("row %+v", first)
	}

	again, created, err := s.CreateUpdateRun(ctx, store.UpdateRun{
		ID: first.ID, OrgID: o.orgA.ID, HostID: o.hostA.ID, ContainerID: "web",
		ImageRef: "nginx:1", FromDigest: "sha256:from", ToDigest: "sha256:to",
		Trigger: store.UpdateTriggerUI,
	})
	if err != nil || created || again.ID != first.ID {
		t.Fatalf("repeat id: created=%v err=%v id=%s", created, err, again.ID)
	}

	_, _, err = s.CreateUpdateRun(ctx, store.UpdateRun{
		OrgID: o.orgA.ID, HostID: o.hostA.ID, ContainerID: "web",
		ImageRef: "nginx:1", FromDigest: "sha256:from", ToDigest: "sha256:other",
		Trigger: store.UpdateTriggerAPI,
	})
	if !errors.Is(err, store.ErrActiveUpdate) {
		t.Fatalf("second active run: %v", err)
	}

	active, err := s.NonTerminalUpdateRun(ctx, o.orgA.ID, o.hostA.ID, "web")
	if err != nil || active.ID != first.ID {
		t.Fatalf("non-terminal: %+v %v", active, err)
	}
	if _, err := s.NonTerminalUpdateRun(ctx, o.orgA.ID, o.hostB.ID, "web"); err == nil {
		t.Fatal("non-terminal run visible on another host")
	}

	long := strings.Repeat("d", store.MaxUpdateDetailBytes+20)
	moved, applied, err := s.ApplyUpdateEvent(ctx, o.orgA.ID, o.hostA.ID, first.ID, store.UpdatePulling, long)
	if err != nil || !applied || moved.Status != store.UpdatePulling {
		t.Fatalf("pulling: applied=%v %+v %v", applied, moved, err)
	}
	if len(moved.Detail) > store.MaxUpdateDetailBytes {
		t.Fatalf("detail %d bytes", len(moved.Detail))
	}

	if _, applied, err := s.ApplyUpdateEvent(ctx, o.orgA.ID, o.hostB.ID, first.ID, store.UpdateHealthy, "no"); err == nil || applied {
		t.Fatalf("other host applied=%v err=%v", applied, err)
	}
	if _, applied, err := s.ApplyUpdateEvent(ctx, o.orgB.ID, o.hostA.ID, first.ID, store.UpdateHealthy, "no"); err == nil || applied {
		t.Fatalf("other org applied=%v err=%v", applied, err)
	}
	if _, _, err := s.ApplyUpdateEvent(ctx, o.orgA.ID, o.hostA.ID, uuid.New(), store.UpdateHealthy, "no"); err == nil {
		t.Fatal("unknown run applied")
	}

	healthy, applied, err := s.ApplyUpdateEvent(ctx, o.orgA.ID, o.hostA.ID, first.ID, store.UpdateHealthy, "ok")
	if err != nil || !applied || healthy.Status != store.UpdateHealthy || healthy.Detail != "ok" {
		t.Fatalf("healthy: applied=%v %+v %v", applied, healthy, err)
	}
	stuck, applied, err := s.ApplyUpdateEvent(ctx, o.orgA.ID, o.hostA.ID, first.ID, store.UpdateFailed, "late")
	if err != nil || applied || stuck.Status != store.UpdateHealthy || stuck.Detail != "ok" {
		t.Fatalf("terminal overwritten: applied=%v %+v %v", applied, stuck, err)
	}

	second, _, err := s.CreateUpdateRun(ctx, store.UpdateRun{
		OrgID: o.orgA.ID, HostID: o.hostA.ID, ContainerID: "web",
		ImageRef: "nginx:1", FromDigest: "sha256:from", ToDigest: "sha256:next",
		Trigger: store.UpdateTriggerAPI,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.NonTerminalUpdateRun(ctx, o.orgA.ID, o.hostA.ID, "web"); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListUpdateRuns(ctx, o.orgA.ID, o.hostA.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	var webIDs []uuid.UUID
	for _, r := range list {
		if r.ContainerID == "web" {
			webIDs = append(webIDs, r.ID)
		}
	}
	if len(webIDs) != 2 || webIDs[0] != second.ID || webIDs[1] != first.ID {
		t.Fatalf("list newest first: %+v", list)
	}
	one, err := s.ListUpdateRuns(ctx, o.orgA.ID, o.hostA.ID, 1)
	if err != nil || len(one) != 1 || one[0].ID != second.ID {
		t.Fatalf("limit: %+v %v", one, err)
	}
	if _, err := s.GetUpdateRun(ctx, o.orgB.ID, first.ID); err == nil {
		t.Fatal("other organisation read the run")
	}

	scoped := s.ForOrg(o.orgA.ID)
	if err := scoped.ExecForTest(ctx, "UPDATE update_runs SET image_ref = 'pwned'"); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("column grant allowed image_ref update: %v", err)
	}
	if _, applied, err := scoped.ApplyUpdateEvent(ctx, o.orgA.ID, o.hostA.ID, second.ID, store.UpdateStarting, "go"); err != nil || !applied {
		t.Fatalf("scoped status update: applied=%v %v", applied, err)
	}
}

func TestMarkStaleUpdateRuns(t *testing.T) {
	o := seedTwoOrgs(t)
	ctx := context.Background()
	fresh, _, err := o.s.CreateUpdateRun(ctx, store.UpdateRun{
		OrgID: o.orgA.ID, HostID: o.hostA.ID, ContainerID: "fresh",
		ImageRef: "img", FromDigest: "sha256:a", ToDigest: "sha256:b",
		Trigger: store.UpdateTriggerPolicy,
	})
	if err != nil {
		t.Fatal(err)
	}
	old, _, err := o.s.CreateUpdateRun(ctx, store.UpdateRun{
		OrgID: o.orgA.ID, HostID: o.hostA.ID, ContainerID: "old",
		ImageRef: "img", FromDigest: "sha256:a", ToDigest: "sha256:c",
		Trigger: store.UpdateTriggerUI,
	})
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-31 * time.Minute)
	if _, err := o.s.Pool().Exec(ctx, `UPDATE update_runs SET updated_at = $2 WHERE id = $1`, old.ID, past); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	marked, err := o.s.MarkStaleUpdateRuns(ctx, uuid.Nil, uuid.Nil, now, store.StaleUpdateAge)
	if err != nil {
		t.Fatal(err)
	}
	if len(marked) != 1 || marked[0].ID != old.ID || marked[0].Status != store.UpdateUnknown {
		t.Fatalf("marked %+v", marked)
	}
	if marked[0].Detail != "no terminal event" {
		t.Fatalf("detail %q", marked[0].Detail)
	}
	got, err := o.s.GetUpdateRun(ctx, o.orgA.ID, fresh.ID)
	if err != nil || got.Status != store.UpdatePending {
		t.Fatalf("fresh run %+v %v", got, err)
	}
	again, err := o.s.MarkStaleUpdateRuns(ctx, o.orgA.ID, o.hostA.ID, now, store.StaleUpdateAge)
	if err != nil || len(again) != 0 {
		t.Fatalf("second sweep %+v %v", again, err)
	}
	if _, applied, err := o.s.ApplyUpdateEvent(ctx, o.orgA.ID, o.hostA.ID, old.ID, store.UpdateHealthy, "late"); err != nil || applied {
		t.Fatalf("unknown overwritten: applied=%v %v", applied, err)
	}
}
