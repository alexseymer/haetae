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
