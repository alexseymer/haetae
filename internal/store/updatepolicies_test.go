//go:build integration

package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/alexseymer/haetae/internal/store"
)

func TestUpdatePolicyDefaultMissingRow(t *testing.T) {
	o := seedTwoOrgs(t)
	got, err := o.s.GetUpdatePolicy(context.Background(), o.orgA.ID, o.hostA.ID, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode != store.UpdatePolicyManual || !got.PatchOnly || got.Paused {
		t.Fatalf("default %+v", got)
	}
}

func TestUpdatePolicyPauseAfterPolicyFailure(t *testing.T) {
	for _, status := range []string{store.UpdateRolledBack, store.UpdateRollbackFailed, store.UpdateFailed, store.UpdateUnknown} {
		t.Run(status, func(t *testing.T) {
			o := seedTwoOrgs(t)
			ctx := context.Background()
			putAuto(t, o, "shop")
			run := startPolicyRun(t, o, "shop", "web", "sha256:to-"+status)
			finishRun(t, o, run, status)
			got, err := o.s.GetUpdatePolicy(ctx, o.orgA.ID, o.hostA.ID, "shop")
			if err != nil {
				t.Fatal(err)
			}
			if !got.Paused || got.PausedStatus != status || got.PausedRunID != run.ID {
				t.Fatalf("paused %+v", got)
			}
		})
	}
}

func TestUpdatePolicyNoPauseAfterRefusedHealthyOrUIFailure(t *testing.T) {
	o := seedTwoOrgs(t)
	ctx := context.Background()
	putAuto(t, o, "shop")

	refused := startPolicyRun(t, o, "shop", "web", "sha256:refused")
	finishRun(t, o, refused, store.UpdateRefused)
	got, err := o.s.GetUpdatePolicy(ctx, o.orgA.ID, o.hostA.ID, "shop")
	if err != nil || got.Paused {
		t.Fatalf("refused paused=%v err=%v", got.Paused, err)
	}

	healthy := startPolicyRun(t, o, "shop", "web2", "sha256:healthy")
	finishRun(t, o, healthy, store.UpdateHealthy)
	got, err = o.s.GetUpdatePolicy(ctx, o.orgA.ID, o.hostA.ID, "shop")
	if err != nil || got.Paused {
		t.Fatalf("healthy paused=%v err=%v", got.Paused, err)
	}

	ui, _, err := o.s.CreateUpdateRun(ctx, store.UpdateRun{
		OrgID: o.orgA.ID, HostID: o.hostA.ID, ContainerID: "web3", Project: "shop",
		ImageRef: "nginx:1", FromDigest: "sha256:from", ToDigest: "sha256:ui",
		Trigger: store.UpdateTriggerUI,
	})
	if err != nil {
		t.Fatal(err)
	}
	finishRun(t, o, ui, store.UpdateFailed)
	got, err = o.s.GetUpdatePolicy(ctx, o.orgA.ID, o.hostA.ID, "shop")
	if err != nil || got.Paused {
		t.Fatalf("ui failure paused=%v err=%v", got.Paused, err)
	}
}

func TestUpdatePolicyUnknownThenHealthyEndsPause(t *testing.T) {
	o := seedTwoOrgs(t)
	ctx := context.Background()
	putAuto(t, o, "shop")
	run := startPolicyRun(t, o, "shop", "web", "sha256:late")
	finishRun(t, o, run, store.UpdateUnknown)
	got, err := o.s.GetUpdatePolicy(ctx, o.orgA.ID, o.hostA.ID, "shop")
	if err != nil || !got.Paused {
		t.Fatalf("unknown should pause: %+v %v", got, err)
	}
	finishRun(t, o, run, store.UpdateHealthy)
	got, err = o.s.GetUpdatePolicy(ctx, o.orgA.ID, o.hostA.ID, "shop")
	if err != nil || got.Paused {
		t.Fatalf("late healthy should end pause: %+v %v", got, err)
	}
}

func TestUpdatePolicyResumeAndManualToAuto(t *testing.T) {
	o := seedTwoOrgs(t)
	ctx := context.Background()
	putAuto(t, o, "shop")
	run := startPolicyRun(t, o, "shop", "web", "sha256:fail")
	finishRun(t, o, run, store.UpdateFailed)
	if _, err := o.s.PutUpdatePolicy(ctx, store.UpdatePolicy{
		OrgID: o.orgA.ID, HostID: o.hostA.ID, Stack: "shop",
		Mode: store.UpdatePolicyAuto, PatchOnly: true,
	}, true); err != nil {
		t.Fatal(err)
	}
	got, err := o.s.GetUpdatePolicy(ctx, o.orgA.ID, o.hostA.ID, "shop")
	if err != nil || got.Paused {
		t.Fatalf("resume: %+v %v", got, err)
	}

	putAuto(t, o, "blog")
	run = startPolicyRun(t, o, "blog", "web", "sha256:fail2")
	finishRun(t, o, run, store.UpdateRolledBack)
	if _, err := o.s.PutUpdatePolicy(ctx, store.UpdatePolicy{
		OrgID: o.orgA.ID, HostID: o.hostA.ID, Stack: "blog",
		Mode: store.UpdatePolicyManual, PatchOnly: true,
	}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := o.s.PutUpdatePolicy(ctx, store.UpdatePolicy{
		OrgID: o.orgA.ID, HostID: o.hostA.ID, Stack: "blog",
		Mode: store.UpdatePolicyAuto, PatchOnly: true,
	}, false); err != nil {
		t.Fatal(err)
	}
	got, err = o.s.GetUpdatePolicy(ctx, o.orgA.ID, o.hostA.ID, "blog")
	if err != nil || got.Paused {
		t.Fatalf("manual to auto: %+v %v", got, err)
	}
}

func TestUpdatePolicyWindowEditDoesNotResume(t *testing.T) {
	o := seedTwoOrgs(t)
	ctx := context.Background()
	putAuto(t, o, "shop")
	before, err := o.s.GetUpdatePolicy(ctx, o.orgA.ID, o.hostA.ID, "shop")
	if err != nil {
		t.Fatal(err)
	}
	run := startPolicyRun(t, o, "shop", "web", "sha256:fail")
	finishRun(t, o, run, store.UpdateFailed)
	time.Sleep(5 * time.Millisecond)
	if _, err := o.s.PutUpdatePolicy(ctx, store.UpdatePolicy{
		OrgID: o.orgA.ID, HostID: o.hostA.ID, Stack: "shop",
		Mode: store.UpdatePolicyAuto, Window: "09:00-17:00", PatchOnly: true,
	}, false); err != nil {
		t.Fatal(err)
	}
	got, err := o.s.GetUpdatePolicy(ctx, o.orgA.ID, o.hostA.ID, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Paused {
		t.Fatal("window edit resumed the policy")
	}
	if !got.ResumedAt.Equal(before.ResumedAt) {
		t.Fatalf("resumed_at changed: %v -> %v", before.ResumedAt, got.ResumedAt)
	}
}

func putAuto(t *testing.T, o twoOrgs, stack string) {
	t.Helper()
	if _, err := o.s.PutUpdatePolicy(context.Background(), store.UpdatePolicy{
		OrgID: o.orgA.ID, HostID: o.hostA.ID, Stack: stack,
		Mode: store.UpdatePolicyAuto, PatchOnly: true,
	}, false); err != nil {
		t.Fatal(err)
	}
}

func startPolicyRun(t *testing.T, o twoOrgs, stack, cid, digest string) store.UpdateRun {
	t.Helper()
	run, created, err := o.s.CreateUpdateRun(context.Background(), store.UpdateRun{
		OrgID: o.orgA.ID, HostID: o.hostA.ID, ContainerID: cid, Project: stack,
		ImageRef: "nginx:1", FromDigest: "sha256:from", ToDigest: digest,
		Trigger: store.UpdateTriggerPolicy,
	})
	if err != nil || !created {
		t.Fatalf("create: created=%v err=%v", created, err)
	}
	return run
}

func finishRun(t *testing.T, o twoOrgs, run store.UpdateRun, status string) {
	t.Helper()
	if status == store.UpdateUnknown {
		if _, _, err := o.s.ApplyUpdateEvent(context.Background(), o.orgA.ID, o.hostA.ID, run.ID, store.UpdatePulling, "pull"); err != nil {
			t.Fatal(err)
		}
		if _, err := o.s.MarkStaleUpdateRuns(context.Background(), o.orgA.ID, o.hostA.ID, time.Now().Add(time.Hour), time.Minute); err != nil {
			t.Fatal(err)
		}
		return
	}
	if _, applied, err := o.s.ApplyUpdateEvent(context.Background(), o.orgA.ID, o.hostA.ID, run.ID, status, status); err != nil || !applied {
		t.Fatalf("apply %s: applied=%v err=%v", status, applied, err)
	}
}

const (
	polFrom = "sha256:from"
	polTo   = "sha256:to"
)

// policyRunFixture has an auto policy for shop and one eligible, healthy
// container web of service web.
func policyRunFixture(t *testing.T) (twoOrgs, store.UpdateRun, store.UpdatePolicy) {
	t.Helper()
	o := seedTwoOrgs(t)
	putAuto(t, o, "shop")
	setPolicyContainers(t, o, store.Container{ContainerID: "web", Name: "web-1", Stack: "shop", Service: "web", State: "running", Health: "healthy"})
	setPolicyCandidate(t, o, "eligible", polTo)
	seen, err := o.s.GetUpdatePolicy(context.Background(), o.orgA.ID, o.hostA.ID, "shop")
	if err != nil {
		t.Fatal(err)
	}
	return o, store.UpdateRun{
		OrgID: o.orgA.ID, HostID: o.hostA.ID, ContainerID: "web", Project: "shop",
		ImageRef: "nginx:1", FromDigest: polFrom, ToDigest: polTo,
	}, seen
}

func setPolicyContainers(t *testing.T, o twoOrgs, cs ...store.Container) {
	t.Helper()
	if err := o.s.ReplaceContainers(context.Background(), o.orgA.ID, o.hostA.ID, cs, true); err != nil {
		t.Fatal(err)
	}
}

func setPolicyCandidate(t *testing.T, o twoOrgs, decision, digest string) {
	t.Helper()
	if err := o.s.UpsertImageUpdate(context.Background(), store.ImageUpdate{
		OrgID: o.orgA.ID, HostID: o.hostA.ID, ContainerID: "web", Image: "nginx:1",
		RunningDigest: polFrom, CandidateDigest: digest, Decision: decision, Reason: "test",
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCreatePolicyUpdateRun(t *testing.T) {
	o, in, seen := policyRunFixture(t)
	run, created, err := o.s.CreatePolicyUpdateRun(context.Background(), in, seen)
	if err != nil || !created {
		t.Fatalf("created=%v err=%v", created, err)
	}
	if run.Trigger != store.UpdateTriggerPolicy || run.StartedBy != nil || run.Status != store.UpdatePending {
		t.Fatalf("run %+v", run)
	}
	if _, created, err = o.s.CreatePolicyUpdateRun(context.Background(), in, seen); err != nil || created {
		t.Fatalf("second: created=%v err=%v", created, err)
	}
}

// Everything that can change between the decision and the insert stops the run.
func TestCreatePolicyUpdateRunRechecks(t *testing.T) {
	ctx := context.Background()
	put := func(t *testing.T, o twoOrgs, mode, window string, patchOnly bool) {
		t.Helper()
		if _, err := o.s.PutUpdatePolicy(ctx, store.UpdatePolicy{
			OrgID: o.orgA.ID, HostID: o.hostA.ID, Stack: "shop",
			Mode: mode, Window: window, PatchOnly: patchOnly,
		}, false); err != nil {
			t.Fatal(err)
		}
	}
	web := store.Container{ContainerID: "web", Name: "web-1", Stack: "shop", Service: "web", State: "running", Health: "healthy"}
	cases := map[string]func(t *testing.T, o twoOrgs){
		"manual":        func(t *testing.T, o twoOrgs) { put(t, o, store.UpdatePolicyManual, "", true) },
		"window edited": func(t *testing.T, o twoOrgs) { put(t, o, store.UpdatePolicyAuto, "01:00-02:00", true) },
		"patch edited":  func(t *testing.T, o twoOrgs) { put(t, o, store.UpdatePolicyAuto, "", false) },
		"paused": func(t *testing.T, o twoOrgs) {
			finishRun(t, o, startPolicyRun(t, o, "shop", "db", "sha256:other"), store.UpdateFailed)
		},
		"no longer eligible": func(t *testing.T, o twoOrgs) { setPolicyCandidate(t, o, "wait", polTo) },
		"newer candidate":    func(t *testing.T, o twoOrgs) { setPolicyCandidate(t, o, "eligible", "sha256:newer") },
		"container removed":  func(t *testing.T, o twoOrgs) { setPolicyContainers(t, o) },
		"unhealthy replica": func(t *testing.T, o twoOrgs) {
			two := web
			two.ContainerID, two.Name, two.Health = "web2", "web-2", "unhealthy"
			setPolicyContainers(t, o, web, two)
		},
		"digest refused before": func(t *testing.T, o twoOrgs) {
			finishRun(t, o, startPolicyRun(t, o, "shop", "old", polTo), store.UpdateRefused)
		},
		"container had this digest": func(t *testing.T, o twoOrgs) {
			finishRun(t, o, startPolicyRun(t, o, "shop", "web", polTo), store.UpdateHealthy)
		},
		"active run": func(t *testing.T, o twoOrgs) { startPolicyRun(t, o, "shop", "web", "sha256:other") },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			o, in, seen := policyRunFixture(t)
			change(t, o)
			if _, created, err := o.s.CreatePolicyUpdateRun(ctx, in, seen); err != nil || created {
				t.Fatalf("created=%v err=%v", created, err)
			}
		})
	}
	t.Run("unhealthy other service", func(t *testing.T) {
		o, in, seen := policyRunFixture(t)
		db := store.Container{ContainerID: "db", Name: "db-1", Stack: "shop", Service: "db", State: "running", Health: "unhealthy"}
		setPolicyContainers(t, o, web, db)
		if _, created, err := o.s.CreatePolicyUpdateRun(ctx, in, seen); err != nil || !created {
			t.Fatalf("created=%v err=%v", created, err)
		}
	})
}

// A stale run pauses even when the clock of the server is behind the database.
func TestUpdatePolicyStaleRunPausesWithSlowServerClock(t *testing.T) {
	o := seedTwoOrgs(t)
	ctx := context.Background()
	run := startPolicyRun(t, o, "shop", "web", "sha256:stale")
	if _, err := o.s.Pool().Exec(ctx, `UPDATE update_runs SET updated_at = now() - interval '3 hours' WHERE id = $1`, run.ID); err != nil {
		t.Fatal(err)
	}
	putAuto(t, o, "shop")
	if _, err := o.s.MarkStaleUpdateRuns(ctx, o.orgA.ID, o.hostA.ID, time.Now().Add(-time.Hour), time.Minute); err != nil {
		t.Fatal(err)
	}
	got, err := o.s.GetUpdatePolicy(ctx, o.orgA.ID, o.hostA.ID, "shop")
	if err != nil || !got.Paused {
		t.Fatalf("paused=%v err=%v", got.Paused, err)
	}
}

// A run of another service of the Stack fails while the next one starts: the insert waits
// for it, and the checks then see the failure.
func TestCreatePolicyUpdateRunSeesRunThatJustFailed(t *testing.T) {
	o, in, seen := policyRunFixture(t)
	ctx := context.Background()
	ending := startPolicyRun(t, o, "shop", "db", "sha256:other")
	tx, err := o.s.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `UPDATE update_runs SET status = 'failed', updated_at = now() WHERE id = $1`, ending.ID); err != nil {
		t.Fatal(err)
	}

	type result struct {
		created bool
		err     error
	}
	done := make(chan result, 1)
	go func() {
		_, created, err := o.s.CreatePolicyUpdateRun(ctx, in, seen)
		done <- result{created, err}
	}()
	select {
	case r := <-done:
		t.Fatalf("did not wait for the ending run: %+v", r)
	case <-time.After(500 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if r := <-done; r.err != nil || r.created {
		t.Fatalf("created=%v err=%v, want no run after a failure", r.created, r.err)
	}
}
