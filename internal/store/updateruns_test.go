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

	active, err := s.NonTerminalUpdateRun(ctx, o.orgA.ID, o.hostA.ID, "web", "")
	if err != nil || active.ID != first.ID {
		t.Fatalf("non-terminal: %+v %v", active, err)
	}
	if _, err := s.NonTerminalUpdateRun(ctx, o.orgA.ID, o.hostB.ID, "web", ""); err == nil {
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
	if _, err := s.NonTerminalUpdateRun(ctx, o.orgA.ID, o.hostA.ID, "web", ""); err != nil {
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
	if _, applied, err := o.s.ApplyUpdateEvent(ctx, o.orgA.ID, o.hostA.ID, old.ID, store.UpdatePulling, "late"); err != nil || applied {
		t.Fatalf("unknown moved by a non-terminal phase: applied=%v %v", applied, err)
	}
}

func TestUpdateRunOneActivePerProject(t *testing.T) {
	o := seedTwoOrgs(t)
	ctx := context.Background()
	mk := func(container, project, digest string) store.UpdateRun {
		return store.UpdateRun{
			OrgID: o.orgA.ID, HostID: o.hostA.ID, ContainerID: container, Project: project,
			ImageRef: "img", FromDigest: "sha256:from", ToDigest: digest,
			Trigger: store.UpdateTriggerUI,
		}
	}

	first, created, err := o.s.CreateUpdateRun(ctx, mk("web", "shop", "sha256:1"))
	if err != nil || !created || first.Project != "shop" {
		t.Fatalf("create shop/web: created=%v %+v %v", created, first, err)
	}
	if _, _, err := o.s.CreateUpdateRun(ctx, mk("api", "shop", "sha256:2")); !errors.Is(err, store.ErrActiveUpdate) {
		t.Fatalf("second service of shop: %v", err)
	}
	active, err := o.s.NonTerminalUpdateRun(ctx, o.orgA.ID, o.hostA.ID, "api", "shop")
	if err != nil || active.ID != first.ID {
		t.Fatalf("shop lookup: %+v %v", active, err)
	}

	other, created, err := o.s.CreateUpdateRun(ctx, mk("web", "other", "sha256:3"))
	if err != nil || !created || other.Project != "other" {
		t.Fatalf("other project: created=%v %+v %v", created, other, err)
	}
	if got, err := o.s.NonTerminalUpdateRun(ctx, o.orgA.ID, o.hostA.ID, "web", "other"); err != nil || got.ID != other.ID {
		t.Fatalf("other lookup: %+v %v", got, err)
	}

	bare, created, err := o.s.CreateUpdateRun(ctx, mk("solo", "", "sha256:4"))
	if err != nil || !created || bare.Project != "" {
		t.Fatalf("no project: created=%v %+v %v", created, bare, err)
	}
	if _, _, err := o.s.CreateUpdateRun(ctx, mk("solo", "", "sha256:5")); !errors.Is(err, store.ErrActiveUpdate) {
		t.Fatalf("same container without a project: %v", err)
	}
	if _, created, err := o.s.CreateUpdateRun(ctx, mk("other-bare", "", "sha256:6")); err != nil || !created {
		t.Fatalf("different container without a project: created=%v %v", created, err)
	}
	if got, err := o.s.NonTerminalUpdateRun(ctx, o.orgA.ID, o.hostA.ID, "solo", ""); err != nil || got.ID != bare.ID {
		t.Fatalf("container fallback: %+v %v", got, err)
	}

	again, created, err := o.s.CreateUpdateRun(ctx, store.UpdateRun{
		ID: first.ID, OrgID: o.orgA.ID, HostID: o.hostA.ID, ContainerID: "web", Project: "shop",
		ImageRef: "img", FromDigest: "sha256:from", ToDigest: "sha256:1",
		Trigger: store.UpdateTriggerUI,
	})
	if err != nil || created || again.ID != first.ID {
		t.Fatalf("same run id: created=%v id=%s err=%v", created, again.ID, err)
	}

	// haetae_app inserts project; a missing column grant is permission denied,
	// not the unique-index conflict.
	if _, _, err := o.s.ForOrg(o.orgA.ID).CreateUpdateRun(ctx, mk("worker", "shop", "sha256:7")); !errors.Is(err, store.ErrActiveUpdate) {
		t.Fatalf("app role insert: %v", err)
	}
}

func TestApplyUpdateEventUnknownYieldsToTerminal(t *testing.T) {
	o := seedTwoOrgs(t)
	ctx := context.Background()
	mk := func(container, digest string) store.UpdateRun {
		run, _, err := o.s.CreateUpdateRun(ctx, store.UpdateRun{
			OrgID: o.orgA.ID, HostID: o.hostA.ID, ContainerID: container,
			ImageRef: "img", FromDigest: "sha256:from", ToDigest: digest,
			Trigger: store.UpdateTriggerUI,
		})
		if err != nil {
			t.Fatal(err)
		}
		return run
	}
	markUnknown := func(id uuid.UUID) {
		t.Helper()
		if _, err := o.s.Pool().Exec(ctx, `UPDATE update_runs SET status = $2 WHERE id = $1`, id, store.UpdateUnknown); err != nil {
			t.Fatal(err)
		}
	}

	rolled := mk("rolled", "sha256:1")
	markUnknown(rolled.ID)
	got, applied, err := o.s.ApplyUpdateEvent(ctx, o.orgA.ID, o.hostA.ID, rolled.ID, store.UpdateRolledBack, "back")
	if err != nil || !applied || got.Status != store.UpdateRolledBack || got.Detail != "back" {
		t.Fatalf("unknown to rolled_back: applied=%v %+v %v", applied, got, err)
	}

	pulling := mk("pulling", "sha256:2")
	markUnknown(pulling.ID)
	got, applied, err = o.s.ApplyUpdateEvent(ctx, o.orgA.ID, o.hostA.ID, pulling.ID, store.UpdatePulling, "no")
	if err != nil || applied || got.Status != store.UpdateUnknown {
		t.Fatalf("unknown to pulling: applied=%v %+v %v", applied, got, err)
	}

	healthy := mk("healthy", "sha256:3")
	done, applied, err := o.s.ApplyUpdateEvent(ctx, o.orgA.ID, o.hostA.ID, healthy.ID, store.UpdateHealthy, "ok")
	if err != nil || !applied || done.Status != store.UpdateHealthy {
		t.Fatalf("to healthy: applied=%v %+v %v", applied, done, err)
	}
	got, applied, err = o.s.ApplyUpdateEvent(ctx, o.orgA.ID, o.hostA.ID, healthy.ID, store.UpdateFailed, "late")
	if err != nil || applied || got.Status != store.UpdateHealthy || got.Detail != "ok" {
		t.Fatalf("healthy to failed: applied=%v %+v %v", applied, got, err)
	}
}
