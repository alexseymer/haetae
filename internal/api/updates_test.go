//go:build integration

package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/audit"
	"github.com/alexseymer/haetae/internal/auth"
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/updates"
)

const (
	updateRunning   = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	updateCandidate = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	updateImage     = "nginx:1.27"
)

type updateFixture struct {
	e      *env
	snd    *restartSender
	org    store.Org
	host   store.Host
	admin  *client
	member *client
	viewer *client
	other  *client
	read   *client
	upd    *client
	webRun string
}

func newUpdateFixture(t *testing.T) *updateFixture {
	t.Helper()
	snd := &restartSender{connected: true}
	e := newEnv(t, func(c *Config) { c.Sender = snd })
	org, admin := e.addOrgWithUser("update-org", "admin@update.test", "admin")
	hash, err := auth.HashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := e.st.CreateUser(ctx, org.ID, "member@update.test", hash, "member"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.CreateUser(ctx, org.ID, "viewer@update.test", hash, "viewer"); err != nil {
		t.Fatal(err)
	}
	member := e.newClient()
	if s := member.post("/api/login", map[string]string{"email": "member@update.test", "password": testPassword}, nil); s != http.StatusOK {
		t.Fatalf("member login %d", s)
	}
	viewer := e.newClient()
	if s := viewer.post("/api/login", map[string]string{"email": "viewer@update.test", "password": testPassword}, nil); s != http.StatusOK {
		t.Fatalf("viewer login %d", s)
	}
	_, other := e.addOrgWithUser("update-other", "admin@update-other.test", "admin")
	host := e.addHost(org.ID, "box")
	if err := e.st.ReplaceContainers(ctx, org.ID, host.ID, []store.Container{
		{ContainerID: "web", Name: "web", Image: updateImage, State: "running"},
		{ContainerID: "waitc", Name: "waitc", Image: updateImage, State: "running"},
		{ContainerID: "curc", Name: "curc", Image: updateImage, State: "running"},
		{ContainerID: "unkc", Name: "unkc", Image: updateImage, State: "running"},
		{ContainerID: "nodigest", Name: "nodigest", Image: updateImage, State: "running"},
		{ContainerID: "crit", Name: "crit", Image: updateImage, State: "running"},
		{ContainerID: "crit2", Name: "crit2", Image: updateImage, State: "running"},
		{ContainerID: "tok", Name: "tok", Image: updateImage, State: "running"},
		{ContainerID: "disc", Name: "disc", Image: updateImage, State: "running"},
	}, true); err != nil {
		t.Fatal(err)
	}
	f := &updateFixture{
		e: e, snd: snd, org: org, host: host, admin: admin, member: member, viewer: viewer, other: other,
	}
	f.image(t, "web", updates.DecisionEligible, updateRunning, updateCandidate)
	f.image(t, "waitc", updates.DecisionWait, updateRunning, updateCandidate)
	f.image(t, "curc", updates.DecisionCurrent, updateRunning, updateCandidate)
	f.image(t, "unkc", updates.DecisionUnknown, updateRunning, updateCandidate)
	f.image(t, "nodigest", updates.DecisionEligible, updateRunning, "")
	f.image(t, "crit", updates.DecisionEligibleCriticalFix, updateRunning, updateCandidate)
	f.image(t, "crit2", updates.DecisionEligibleCriticalFix, updateRunning, updateCandidate)
	f.image(t, "tok", updates.DecisionEligible, updateRunning, updateCandidate)
	f.image(t, "disc", updates.DecisionEligible, updateRunning, updateCandidate)
	readPlain, _ := e.newToken("admin@update.test", "read", time.Hour)
	f.read = e.tokenClient(readPlain)
	updPlain, _ := e.newToken("admin@update.test", "update", time.Hour)
	f.upd = e.tokenClient(updPlain)
	return f
}

func (f *updateFixture) image(t *testing.T, cid, decision, running, candidate string) {
	t.Helper()
	if err := f.e.st.UpsertImageUpdate(context.Background(), store.ImageUpdate{
		OrgID: f.org.ID, HostID: f.host.ID, ContainerID: cid,
		Image: updateImage, RunningDigest: running, CandidateDigest: candidate,
		Decision: decision, Reason: "test",
	}); err != nil {
		t.Fatal(err)
	}
}

func (f *updateFixture) deployMode(t *testing.T) {
	t.Helper()
	if _, err := f.e.st.MarkConnected(context.Background(), f.host.ID, store.HostInfo{Mode: "deploy", Hostname: "box.example"}, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func (f *updateFixture) path(cid string) string {
	return "/api/hosts/" + f.host.ID.String() + "/containers/" + cid + "/update"
}

func (f *updateFixture) listPath() string {
	return "/api/hosts/" + f.host.ID.String() + "/update-runs"
}

func (f *updateFixture) post(t *testing.T, c *client, cid string, body any) (int, []byte) {
	t.Helper()
	status, _, raw := c.do(http.MethodPost, f.path(cid), body)
	return status, raw
}

func (f *updateFixture) audits(t *testing.T) []store.AuditLog {
	t.Helper()
	list, err := f.e.st.ListAuditLogs(context.Background(), f.org.ID, store.AuditFilter{
		ActionKind: audit.ActionUpdateService, Limit: 50,
	})
	if err != nil {
		t.Fatal(err)
	}
	return list
}

type updateRunBody struct {
	ID          string `json:"id"`
	ContainerID string `json:"containerId"`
	Project     string `json:"project"`
	Status      string `json:"status"`
	Detail      string `json:"detail"`
	Trigger     string `json:"trigger"`
	FromDigest  string `json:"fromDigest"`
	ToDigest    string `json:"toDigest"`
}

func (f *updateFixture) runs(t *testing.T, c *client, query string) []updateRunBody {
	t.Helper()
	var body struct {
		Runs []updateRunBody `json:"runs"`
	}
	if s := c.get(f.listPath()+query, &body); s != http.StatusOK {
		t.Fatalf("list update runs: %d", s)
	}
	return body.Runs
}

func assertNoUpdate(t *testing.T, status int, raw []byte, before, after int) {
	t.Helper()
	if status != http.StatusConflict {
		t.Fatalf("status %d, want 409: %s", status, raw)
	}
	if got := errorText(t, raw); got != "no update available" {
		t.Fatalf("error %q", got)
	}
	if after != before {
		t.Fatal("refused decision sent a command")
	}
}

func TestUpdateEndpoint(t *testing.T) {
	f := newUpdateFixture(t)
	ctx := context.Background()

	t.Run("another org host is 404", func(t *testing.T) {
		status, raw := f.post(t, f.other, "web", map[string]any{})
		if status != http.StatusNotFound {
			t.Fatalf("status %d, want 404: %s", status, raw)
		}
		if s := f.other.get(f.listPath(), nil); s != http.StatusNotFound {
			t.Fatalf("list status %d, want 404", s)
		}
	})

	t.Run("viewer post is 403", func(t *testing.T) {
		before := len(f.snd.cmds)
		status, raw := f.post(t, f.viewer, "web", map[string]any{})
		if status != http.StatusForbidden {
			t.Fatalf("status %d, want 403: %s", status, raw)
		}
		if len(f.snd.cmds) != before {
			t.Fatal("viewer sent a command")
		}
	})

	t.Run("member post is 403", func(t *testing.T) {
		status, raw := f.post(t, f.member, "web", map[string]any{})
		if status != http.StatusForbidden {
			t.Fatalf("status %d, want 403: %s", status, raw)
		}
	})

	t.Run("read token is 403", func(t *testing.T) {
		before := len(f.snd.cmds)
		status, raw := f.post(t, f.read, "web", map[string]any{})
		if status != http.StatusForbidden {
			t.Fatalf("status %d, want 403: %s", status, raw)
		}
		if len(f.snd.cmds) != before {
			t.Fatal("read token sent a command")
		}
	})

	t.Run("host not in deploy mode", func(t *testing.T) {
		before := len(f.snd.cmds)
		status, raw := f.post(t, f.admin, "web", map[string]any{})
		if status != http.StatusConflict {
			t.Fatalf("status %d, want 409: %s", status, raw)
		}
		if got := errorText(t, raw); got != "host is not in deploy mode" {
			t.Fatalf("error %q", got)
		}
		if len(f.snd.cmds) != before {
			t.Fatal("observe-less host sent a command")
		}
	})

	t.Run("host mode observe", func(t *testing.T) {
		if _, err := f.e.st.MarkConnected(ctx, f.host.ID, store.HostInfo{Mode: "observe"}, time.Now()); err != nil {
			t.Fatal(err)
		}
		before := len(f.snd.cmds)
		status, raw := f.post(t, f.admin, "web", map[string]any{})
		if status != http.StatusConflict {
			t.Fatalf("status %d, want 409: %s", status, raw)
		}
		if got := errorText(t, raw); got != "host is not in deploy mode" {
			t.Fatalf("error %q", got)
		}
		if len(f.snd.cmds) != before {
			t.Fatal("observe host sent a command")
		}
	})

	t.Run("decision wait", func(t *testing.T) {
		f.deployMode(t)
		before := len(f.snd.cmds)
		status, raw := f.post(t, f.admin, "waitc", map[string]any{})
		assertNoUpdate(t, status, raw, before, len(f.snd.cmds))
	})

	t.Run("decision current", func(t *testing.T) {
		f.deployMode(t)
		before := len(f.snd.cmds)
		status, raw := f.post(t, f.admin, "curc", map[string]any{})
		assertNoUpdate(t, status, raw, before, len(f.snd.cmds))
	})

	t.Run("decision unknown", func(t *testing.T) {
		f.deployMode(t)
		before := len(f.snd.cmds)
		status, raw := f.post(t, f.admin, "unkc", map[string]any{})
		assertNoUpdate(t, status, raw, before, len(f.snd.cmds))
	})

	t.Run("eligible without candidate", func(t *testing.T) {
		f.deployMode(t)
		before := len(f.snd.cmds)
		status, raw := f.post(t, f.admin, "nodigest", map[string]any{})
		assertNoUpdate(t, status, raw, before, len(f.snd.cmds))
	})

	t.Run("eligible sends the update", func(t *testing.T) {
		f.deployMode(t)
		before := len(f.snd.cmds)
		var started struct {
			RunID string `json:"runId"`
		}
		if s := f.admin.post(f.path("web"), map[string]any{}, &started); s != http.StatusAccepted {
			t.Fatalf("status %d, want 202", s)
		}
		if _, err := uuid.Parse(started.RunID); err != nil {
			t.Fatalf("run id %q: %v", started.RunID, err)
		}
		f.webRun = started.RunID
		if len(f.snd.cmds) != before+1 {
			t.Fatalf("commands %d, want %d", len(f.snd.cmds), before+1)
		}
		cmd := f.snd.cmds[len(f.snd.cmds)-1]
		if cmd.GetAuthorization() != agentv1.Authorization_AUTHORIZATION_USER {
			t.Fatalf("authorization %v", cmd.GetAuthorization())
		}
		us := cmd.GetUpdateService()
		if us == nil {
			t.Fatal("command is not UpdateService")
		}
		if us.GetRunId() != started.RunID || us.GetContainerId() != "web" || us.GetImageRef() != updateImage {
			t.Fatalf("update service %+v", us)
		}
		if us.GetRunningDigest() != updateRunning || us.GetCandidateDigest() != updateCandidate || us.GetHealthSeconds() != 0 {
			t.Fatalf("digests/health %+v", us)
		}
		runID := uuid.MustParse(started.RunID)
		run, err := f.e.st.GetUpdateRun(ctx, f.org.ID, runID)
		if err != nil {
			t.Fatal(err)
		}
		if run.Status != store.UpdatePending || run.FromDigest != updateRunning || run.ToDigest != updateCandidate || run.Trigger != store.UpdateTriggerUI {
			t.Fatalf("run %+v", run)
		}
		aud := f.audits(t)
		if len(aud) == 0 || aud[0].Result != "started" || aud[0].Trigger != audit.TriggerUI || aud[0].ActorKind != audit.ActorUser {
			t.Fatalf("audit %+v", aud)
		}
		if aud[0].Target != f.host.Name+"/web" || strings.Contains(aud[0].Target, "@") {
			t.Fatalf("target %q", aud[0].Target)
		}
		if !strings.Contains(string(aud[0].Detail), started.RunID) || !strings.Contains(string(aud[0].Detail), updateRunning) || !strings.Contains(string(aud[0].Detail), updateCandidate) {
			t.Fatalf("detail %s", aud[0].Detail)
		}
	})

	t.Run("second non-terminal run", func(t *testing.T) {
		before := len(f.snd.cmds)
		status, raw := f.post(t, f.admin, "web", map[string]any{})
		if status != http.StatusConflict {
			t.Fatalf("status %d, want 409: %s", status, raw)
		}
		if got := errorText(t, raw); got != "an update is already running" {
			t.Fatalf("error %q", got)
		}
		if len(f.snd.cmds) != before {
			t.Fatal("second run sent a command")
		}
	})

	t.Run("repeated run id does not start twice", func(t *testing.T) {
		if f.webRun == "" {
			t.Fatal("missing run id from the eligible start")
		}
		before := len(f.snd.cmds)
		var again struct {
			RunID string `json:"runId"`
		}
		if s := f.admin.post(f.path("web"), map[string]any{"runId": f.webRun}, &again); s != http.StatusAccepted {
			t.Fatalf("status %d, want 202", s)
		}
		if again.RunID != f.webRun {
			t.Fatalf("run id %q, want %q", again.RunID, f.webRun)
		}
		if len(f.snd.cmds) != before {
			t.Fatal("repeated run id sent a command")
		}
	})

	t.Run("disconnected", func(t *testing.T) {
		f.deployMode(t)
		f.snd.connected = false
		t.Cleanup(func() { f.snd.connected = true })
		before := len(f.snd.cmds)
		status, raw := f.post(t, f.admin, "disc", map[string]any{})
		if status != http.StatusServiceUnavailable {
			t.Fatalf("status %d, want 503: %s", status, raw)
		}
		if got := errorText(t, raw); got != "host not connected" {
			t.Fatalf("error %q", got)
		}
		if len(f.snd.cmds) != before {
			t.Fatal("disconnected host was sent a command")
		}
		var found bool
		for _, run := range f.runs(t, f.admin, "") {
			if run.ContainerID != "disc" {
				continue
			}
			found = true
			if run.Status != store.UpdateFailed || run.Detail != "host not connected" {
				t.Fatalf("run %+v", run)
			}
		}
		if !found {
			t.Fatal("disconnected start left no run")
		}
	})

	t.Run("update token", func(t *testing.T) {
		f.deployMode(t)
		f.snd.connected = true
		var started struct {
			RunID string `json:"runId"`
		}
		if s := f.upd.post(f.path("tok"), map[string]any{}, &started); s != http.StatusAccepted {
			t.Fatalf("status %d, want 202", s)
		}
		run, err := f.e.st.GetUpdateRun(ctx, f.org.ID, uuid.MustParse(started.RunID))
		if err != nil {
			t.Fatal(err)
		}
		if run.Status != store.UpdatePending || run.Trigger != store.UpdateTriggerAPI {
			t.Fatalf("run %+v", run)
		}
		aud := f.audits(t)
		if len(aud) == 0 || aud[0].Result != "started" || aud[0].Trigger != audit.TriggerAPI {
			t.Fatalf("audit %+v", aud[0])
		}
	})

	t.Run("critical fix needs an explicit token flag", func(t *testing.T) {
		f.deployMode(t)
		before := len(f.snd.cmds)
		status, raw := f.post(t, f.upd, "crit", map[string]any{})
		assertNoUpdate(t, status, raw, before, len(f.snd.cmds))
		var started struct {
			RunID string `json:"runId"`
		}
		if s := f.admin.post(f.path("crit"), map[string]any{}, &started); s != http.StatusAccepted {
			t.Fatalf("admin critical status %d, want 202", s)
		}
		if s := f.upd.post(f.path("crit2"), map[string]any{"critical": true}, &started); s != http.StatusAccepted {
			t.Fatalf("token critical status %d, want 202", s)
		}
	})

	t.Run("viewer and read token can list", func(t *testing.T) {
		if runs := f.runs(t, f.viewer, ""); len(runs) == 0 {
			t.Fatal("viewer list empty")
		}
		one := f.runs(t, f.read, "?limit=1")
		if len(one) != 1 {
			t.Fatalf("limit 1 returned %d", len(one))
		}
		all := f.runs(t, f.read, "?limit=abc")
		if len(all) < 2 {
			t.Fatalf("default limit returned %d", len(all))
		}
		if all[0].ID == "" {
			t.Fatal("missing id")
		}
	})
}

// TestListUpdateRunsChangesNothing: reading the runs must not write. A read
// token reads and nothing more (ADR 0004); marking a stale run unknown is the
// job of the maintenance loop, not of a GET.
func TestListUpdateRunsChangesNothing(t *testing.T) {
	f := newUpdateFixture(t)
	f.deployMode(t)
	status, raw := f.post(t, f.admin, "web", map[string]any{})
	if status != http.StatusAccepted {
		t.Fatalf("start update: %d %s", status, raw)
	}
	ctx := context.Background()
	if _, err := f.e.st.Pool().Exec(ctx,
		`UPDATE update_runs SET updated_at = now() - interval '3 hours' WHERE org_id = $1`, f.org.ID); err != nil {
		t.Fatal(err)
	}
	auditsBefore := len(f.audits(t))
	for _, c := range []*client{f.read, f.viewer, f.admin} {
		runs := f.runs(t, c, "")
		if len(runs) != 1 || runs[0].Status != "pending" {
			t.Fatalf("a read changed the run: %+v", runs)
		}
	}
	if got := len(f.audits(t)); got != auditsBefore {
		t.Fatalf("a read wrote %d audit entries", got-auditsBefore)
	}
}

// TestUpdateRunIDOfAnotherOrganisation: run ids are global primary keys, and a
// client picks them. An id that a run of another organisation already uses
// must answer 409, not the 503 of an unexplained failure, and must not start
// anything or reveal that run.
func TestUpdateRunIDOfAnotherOrganisation(t *testing.T) {
	f := newUpdateFixture(t)
	f.deployMode(t)
	org2, _ := f.e.addOrgWithUser("third-org", "admin@third.test", "admin")
	host2 := f.e.addHost(org2.ID, "box2")
	foreign, _, err := f.e.st.CreateUpdateRun(context.Background(), store.UpdateRun{
		OrgID: org2.ID, HostID: host2.ID, ContainerID: "x", ImageRef: updateImage,
		FromDigest: updateRunning, ToDigest: updateCandidate, Trigger: store.UpdateTriggerUI,
	})
	if err != nil {
		t.Fatal(err)
	}
	before := len(f.snd.cmds)
	status, raw := f.post(t, f.admin, "web", map[string]any{"runId": foreign.ID.String()})
	if status != http.StatusConflict || errorText(t, raw) != "run id already used" {
		t.Fatalf("status %d %s, want 409 run id already used", status, raw)
	}
	if len(f.snd.cmds) != before {
		t.Fatal("a command was sent")
	}
	if runs := f.runs(t, f.admin, ""); len(runs) != 0 {
		t.Fatalf("this organisation sees %d runs, want 0: %+v", len(runs), runs)
	}
}

func (f *updateFixture) runFor(t *testing.T, cid string) updateRunBody {
	t.Helper()
	for _, run := range f.runs(t, f.admin, "") {
		if run.ContainerID == cid {
			return run
		}
	}
	t.Fatalf("no run for %s", cid)
	return updateRunBody{}
}

func (f *updateFixture) auditsForRun(t *testing.T, runID string) []store.AuditLog {
	t.Helper()
	var out []store.AuditLog
	for _, row := range f.audits(t) {
		if strings.Contains(string(row.Detail), runID) {
			out = append(out, row)
		}
	}
	return out
}

func TestUpdateResultDefersTerminalStatusToTheEvent(t *testing.T) {
	f := newUpdateFixture(t)
	f.deployMode(t)
	ctx := context.Background()
	if err := f.e.st.ReplaceContainers(ctx, f.org.ID, f.host.ID, []store.Container{
		{ContainerID: "plain", Name: "plain", Image: updateImage, State: "running"},
		{ContainerID: "observe", Name: "observe", Image: updateImage, State: "running"},
		{ContainerID: "oldcmd", Name: "oldcmd", Image: updateImage, State: "running"},
	}, false); err != nil {
		t.Fatal(err)
	}
	for _, cid := range []string{"plain", "observe", "oldcmd"} {
		f.image(t, cid, updates.DecisionEligible, updateRunning, updateCandidate)
	}

	t.Run("agent error waits for the event", func(t *testing.T) {
		f.snd.result = &agentv1.CommandResult{Error: "not a Compose container"}
		t.Cleanup(func() { f.snd.result = nil })
		before := len(f.snd.cmds)
		status, raw := f.post(t, f.admin, "plain", map[string]any{})
		if status != http.StatusConflict {
			t.Fatalf("status %d, want 409: %s", status, raw)
		}
		if got := errorText(t, raw); got != "not a Compose container" {
			t.Fatalf("error %q", got)
		}
		if len(f.snd.cmds) != before+1 {
			t.Fatalf("commands %d, want %d", len(f.snd.cmds), before+1)
		}
		run := f.runFor(t, "plain")
		if run.Status != store.UpdatePending {
			t.Fatalf("run %+v, want pending", run)
		}
		rows := f.auditsForRun(t, run.ID)
		if len(rows) != 1 || rows[0].Result != "started" {
			t.Fatalf("audits %+v, want one started entry", rows)
		}

		// The agent's event settles the run. The gateway applies it with this
		// store call and writes the terminal audit entry; that half is tested in
		// internal/gateway (TestUpdateEventHealthyAuditsAndUnknownRunIsIgnored and
		// TestUpdateEventUnknownYieldsToRolledBack).
		if _, applied, err := f.e.st.ApplyUpdateEvent(ctx, f.org.ID, f.host.ID, uuid.MustParse(run.ID), store.UpdateRefused, "not a Compose container"); err != nil || !applied {
			t.Fatalf("apply event: applied=%v err=%v", applied, err)
		}
		run = f.runFor(t, "plain")
		if run.Status != store.UpdateRefused || run.Detail != "not a Compose container" {
			t.Fatalf("after event %+v", run)
		}
		if rows := f.auditsForRun(t, run.ID); len(rows) != 1 || rows[0].Result != "started" {
			t.Fatalf("audits %+v, want only the started entry from the API", rows)
		}
	})

	t.Run("policy refusal ends immediately", func(t *testing.T) {
		f.snd.result = &agentv1.CommandResult{Error: "refused: host mode is observe"}
		t.Cleanup(func() { f.snd.result = nil })
		status, raw := f.post(t, f.admin, "observe", map[string]any{})
		if status != http.StatusConflict {
			t.Fatalf("status %d, want 409: %s", status, raw)
		}
		if got := errorText(t, raw); got != "refused: host mode is observe" {
			t.Fatalf("error %q", got)
		}
		run := f.runFor(t, "observe")
		if run.Status != store.UpdateRefused || run.Detail != "refused: host mode is observe" {
			t.Fatalf("run %+v", run)
		}
		rows := f.auditsForRun(t, run.ID)
		if len(rows) != 1 || rows[0].Result != "refused" {
			t.Fatalf("audits %+v, want one refused entry", rows)
		}
	})

	t.Run("unsupported command ends immediately", func(t *testing.T) {
		f.snd.result = &agentv1.CommandResult{Error: "unsupported command"}
		t.Cleanup(func() { f.snd.result = nil })
		status, raw := f.post(t, f.admin, "oldcmd", map[string]any{})
		if status != http.StatusConflict {
			t.Fatalf("status %d, want 409: %s", status, raw)
		}
		if got := errorText(t, raw); got != "unsupported command" {
			t.Fatalf("error %q", got)
		}
		run := f.runFor(t, "oldcmd")
		if run.Status != store.UpdateFailed || run.Detail != "unsupported command" {
			t.Fatalf("run %+v", run)
		}
		rows := f.auditsForRun(t, run.ID)
		if len(rows) != 1 || rows[0].Result != "failed" {
			t.Fatalf("audits %+v, want one failed entry", rows)
		}
	})
}

func TestUpdateOneActiveRunPerProject(t *testing.T) {
	f := newUpdateFixture(t)
	f.deployMode(t)
	ctx := context.Background()
	if err := f.e.st.ReplaceContainers(ctx, f.org.ID, f.host.ID, []store.Container{
		{ContainerID: "shop-web", Name: "web", Stack: "shop", Image: updateImage, State: "running"},
		{ContainerID: "shop-api", Name: "api", Stack: "shop", Image: updateImage, State: "running"},
		{ContainerID: "other-web", Name: "web", Stack: "other", Image: updateImage, State: "running"},
	}, false); err != nil {
		t.Fatal(err)
	}
	for _, cid := range []string{"shop-web", "shop-api", "other-web"} {
		f.image(t, cid, updates.DecisionEligible, updateRunning, updateCandidate)
	}

	var started struct {
		RunID string `json:"runId"`
	}
	if s := f.admin.post(f.path("shop-web"), map[string]any{}, &started); s != http.StatusAccepted {
		t.Fatalf("shop-web status %d, want 202", s)
	}
	run := f.runFor(t, "shop-web")
	if run.ID != started.RunID || run.Project != "shop" || run.Status != store.UpdatePending {
		t.Fatalf("run %+v", run)
	}
	stored, err := f.e.st.GetUpdateRun(ctx, f.org.ID, uuid.MustParse(started.RunID))
	if err != nil || stored.Project != "shop" {
		t.Fatalf("stored %+v %v", stored, err)
	}

	before := len(f.snd.cmds)
	status, raw := f.post(t, f.admin, "shop-api", map[string]any{})
	if status != http.StatusConflict {
		t.Fatalf("status %d, want 409: %s", status, raw)
	}
	if got := errorText(t, raw); got != "an update is already running" {
		t.Fatalf("error %q", got)
	}
	if len(f.snd.cmds) != before {
		t.Fatal("second service of the same project sent a command")
	}
	for _, run := range f.runs(t, f.admin, "") {
		if run.ContainerID == "shop-api" {
			t.Fatalf("second service created a run %+v", run)
		}
	}

	before = len(f.snd.cmds)
	if s := f.admin.post(f.path("other-web"), map[string]any{}, &started); s != http.StatusAccepted {
		t.Fatalf("other project status %d, want 202", s)
	}
	if len(f.snd.cmds) != before+1 {
		t.Fatal("another project was not sent a command")
	}
	other := f.runFor(t, "other-web")
	if other.Project != "other" || other.Status != store.UpdatePending || other.ID != started.RunID {
		t.Fatalf("other run %+v", other)
	}
	us := f.snd.cmds[len(f.snd.cmds)-1].GetUpdateService()
	if us == nil || us.GetContainerId() != "other-web" {
		t.Fatalf("command %+v", us)
	}
}
