//go:build integration

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/agent/ingress"
	"github.com/alexseymer/haetae/internal/audit"
	"github.com/alexseymer/haetae/internal/auth"
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
	"github.com/alexseymer/haetae/internal/store"
)

// restartSender is the fake command sender the API tests use for scan,
// extended so a restart test can look at the row written before Send returns.
type restartSender struct {
	connected  bool
	result     *agentv1.CommandResult
	err        error
	cmds       []*agentv1.Command
	beforeSend func()
}

func (s *restartSender) Connected(uuid.UUID) bool { return s.connected }

func (s *restartSender) Send(_ context.Context, _ uuid.UUID, cmd *agentv1.Command) (*agentv1.CommandResult, error) {
	if s.beforeSend != nil {
		s.beforeSend()
	}
	s.cmds = append(s.cmds, cmd)
	if s.err != nil {
		return nil, s.err
	}
	if s.result != nil {
		return s.result, nil
	}
	return &agentv1.CommandResult{}, nil
}

type restartFixture struct {
	e     *env
	snd   *restartSender
	org   store.Org
	host  store.Host
	user  store.User
	admin *client
}

func newRestartFixture(t *testing.T, connected bool) *restartFixture {
	t.Helper()
	snd := &restartSender{connected: connected}
	e := newEnv(t, func(c *Config) { c.Sender = snd })
	org, admin := e.addOrgWithUser("restart-org", "admin@restart.test", "admin")
	hash, err := auth.HashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.CreateUser(context.Background(), org.ID, "member@restart.test", hash, "member"); err != nil {
		t.Fatal(err)
	}
	user, err := e.st.UserByEmail(context.Background(), "admin@restart.test")
	if err != nil {
		t.Fatal(err)
	}
	host := e.addHost(org.ID, "box")
	if err := e.st.ReplaceContainers(context.Background(), org.ID, host.ID, []store.Container{
		{ContainerID: "web", Name: "web", State: "running", Health: "healthy"},
		{ContainerID: "worker", Name: "worker", State: "running", Health: "healthy"},
		{ContainerID: "caddy", Name: ingress.DefaultContainerName, State: "running"},
		{ContainerID: "renamed", Name: "custom-caddy", State: "running", Health: "healthy"},
		{ContainerID: "busy", Name: "busy", State: "running", Health: "healthy"},
		{ContainerID: "quiet", Name: "quiet", State: "running", Health: "healthy"},
		{ContainerID: "idle", Name: "idle", State: "running", Health: "healthy"},
		{ContainerID: "gate", Name: "gate", State: "running", Health: "healthy"},
		{ContainerID: "demote", Name: "demote", State: "running", Health: "healthy"},
		{ContainerID: "storeerr", Name: "storeerr", State: "running", Health: "healthy"},
		{ContainerID: "edge", Name: "edge", State: "running", Health: "healthy"},
	}, true); err != nil {
		t.Fatal(err)
	}
	return &restartFixture{e: e, snd: snd, org: org, host: host, user: user, admin: admin}
}

func (f *restartFixture) path(cid string) string {
	return "/api/hosts/" + f.host.ID.String() + "/containers/" + cid + "/restart"
}

func (f *restartFixture) post(t *testing.T, c *client, cid string) (int, []byte) {
	t.Helper()
	status, _, raw := c.do(http.MethodPost, f.path(cid), map[string]any{})
	return status, raw
}

func errorText(t *testing.T, raw []byte) string {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("error json: %v %s", err, raw)
	}
	return body.Error
}

func (f *restartFixture) audits(t *testing.T) []store.AuditLog {
	t.Helper()
	list, err := f.e.st.ListAuditLogs(context.Background(), f.org.ID, store.AuditFilter{
		ActionKind: audit.ActionRestart, Limit: 50,
	})
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func (f *restartFixture) apiAction(t *testing.T, cid string) store.AIAction {
	t.Helper()
	list, err := f.e.st.ListActions(context.Background(), f.org.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range list {
		if row.ContainerID == cid && row.Origin == store.ActionOriginAPI {
			return row
		}
	}
	t.Fatalf("no api ai_actions row for %s", cid)
	return store.AIAction{}
}

func assertUserRestart(t *testing.T, cmd *agentv1.Command, cid string) {
	t.Helper()
	if cmd.GetAuthorization() != agentv1.Authorization_AUTHORIZATION_USER {
		t.Fatalf("authorization = %v, want AUTHORIZATION_USER", cmd.GetAuthorization())
	}
	got := ""
	if cmd.GetRestartContainer() != nil {
		got = cmd.GetRestartContainer().GetContainerId()
	}
	if got != cid {
		t.Fatalf("container = %q, want %q", got, cid)
	}
	if _, err := uuid.Parse(cmd.GetId()); err != nil {
		t.Fatalf("command id %q: %v", cmd.GetId(), err)
	}
}

func TestRestartEndpoint(t *testing.T) {
	f := newRestartFixture(t, true)
	ctx := context.Background()
	member := f.e.newClient()
	if s := member.post("/api/login", map[string]string{"email": "member@restart.test", "password": testPassword}, nil); s != http.StatusOK {
		t.Fatalf("member login %d", s)
	}
	readPlain, _ := f.e.newToken("admin@restart.test", "read", time.Hour)
	read := f.e.tokenClient(readPlain)
	restartPlain, _ := f.e.newToken("admin@restart.test", "restart", time.Hour)
	restartTok := f.e.tokenClient(restartPlain)

	t.Run("member forbidden", func(t *testing.T) {
		before := len(f.snd.cmds)
		status, raw := f.post(t, member, "web")
		if status != http.StatusForbidden {
			t.Fatalf("status %d, want 403: %s", status, raw)
		}
		if len(f.snd.cmds) != before {
			t.Fatalf("member restart sent a command")
		}
	})

	t.Run("read token forbidden", func(t *testing.T) {
		before := len(f.snd.cmds)
		status, raw := f.post(t, read, "web")
		if status != http.StatusForbidden {
			t.Fatalf("status %d, want 403: %s", status, raw)
		}
		if len(f.snd.cmds) != before {
			t.Fatalf("read token sent a command")
		}
	})

	t.Run("default ingress refused", func(t *testing.T) {
		beforeCmds := len(f.snd.cmds)
		beforeAudits := len(f.audits(t))
		status, raw := f.post(t, f.admin, "caddy")
		if status != http.StatusConflict {
			t.Fatalf("status %d, want 409: %s", status, raw)
		}
		if got := errorText(t, raw); got != "refused: the ingress container is managed by the agent" {
			t.Fatalf("error %q", got)
		}
		if len(f.snd.cmds) != beforeCmds {
			t.Fatalf("ingress restart sent a command")
		}
		n, err := f.e.st.CountRecentRestarts(ctx, f.org.ID, "caddy", time.Now().Add(-time.Hour))
		if err != nil || n != 0 {
			t.Fatalf("ingress counted as a restart: n=%d err=%v", n, err)
		}
		aud := f.audits(t)
		if len(aud) != beforeAudits+1 {
			t.Fatalf("audit entries %d, want %d", len(aud), beforeAudits+1)
		}
		if aud[0].Trigger != audit.TriggerUI || aud[0].Result != "refused: the ingress container is managed by the agent" {
			t.Fatalf("audit %+v", aud[0])
		}
		if aud[0].Target != f.host.Name+"/"+ingress.DefaultContainerName {
			t.Fatalf("target %q", aud[0].Target)
		}
	})

	t.Run("admin session", func(t *testing.T) {
		saw := make(chan string, 1)
		f.snd.beforeSend = func() {
			list, err := f.e.st.ListActions(context.Background(), f.org.ID, 20)
			if err != nil {
				saw <- err.Error()
				return
			}
			for _, row := range list {
				if row.ContainerID != "web" || row.Origin != store.ActionOriginAPI {
					continue
				}
				if row.Outcome != store.ActionSent {
					saw <- "outcome " + row.Outcome + ", want sent"
					return
				}
				if row.ApprovedBy == nil || *row.ApprovedBy != f.user.ID {
					saw <- "actor not recorded"
					return
				}
				saw <- ""
				return
			}
			saw <- "no api row before send"
		}
		t.Cleanup(func() { f.snd.beforeSend = nil })

		beforeCmds := len(f.snd.cmds)
		beforeAudits := len(f.audits(t))
		status, raw := f.post(t, f.admin, "web")
		if status != http.StatusOK {
			t.Fatalf("status %d, want 200: %s", status, raw)
		}
		var body struct {
			Result string `json:"result"`
		}
		if err := json.Unmarshal(raw, &body); err != nil || body.Result != "ok" {
			t.Fatalf("body %s", raw)
		}
		select {
		case note := <-saw:
			if note != "" {
				t.Fatal(note)
			}
		default:
			t.Fatal("command was not sent")
		}
		if len(f.snd.cmds) != beforeCmds+1 {
			t.Fatalf("commands %d, want %d", len(f.snd.cmds), beforeCmds+1)
		}
		assertUserRestart(t, f.snd.cmds[len(f.snd.cmds)-1], "web")

		row := f.apiAction(t, "web")
		if row.Outcome != store.ActionSucceeded {
			t.Fatalf("outcome after send = %q, want succeeded", row.Outcome)
		}
		aud := f.audits(t)
		if len(aud) != beforeAudits+1 {
			t.Fatalf("audit entries %d, want %d", len(aud), beforeAudits+1)
		}
		if aud[0].ActorKind != audit.ActorUser || aud[0].Trigger != audit.TriggerUI || aud[0].Result != "ok" {
			t.Fatalf("audit %+v", aud[0])
		}
		if aud[0].ActorID == nil || *aud[0].ActorID != f.user.ID {
			t.Fatalf("actor %v", aud[0].ActorID)
		}
		if aud[0].Target != f.host.Name+"/web" {
			t.Fatalf("target %q", aud[0].Target)
		}

		var listed struct {
			Actions []struct {
				ContainerID string  `json:"containerId"`
				Origin      string  `json:"origin"`
				Outcome     string  `json:"outcome"`
				ApprovedBy  *string `json:"approvedBy"`
			} `json:"actions"`
		}
		if s := f.admin.get("/api/actions", &listed); s != http.StatusOK {
			t.Fatalf("list actions %d", s)
		}
		found := false
		for _, a := range listed.Actions {
			if a.ContainerID == "web" && a.Origin == store.ActionOriginAPI && a.Outcome == store.ActionSucceeded &&
				a.ApprovedBy != nil && *a.ApprovedBy == f.user.ID.String() {
				found = true
			}
		}
		if !found {
			t.Fatalf("GET /api/actions missing the api restart: %+v", listed.Actions)
		}
	})

	t.Run("restart token", func(t *testing.T) {
		beforeAudits := len(f.audits(t))
		beforeCmds := len(f.snd.cmds)
		status, raw := f.post(t, restartTok, "worker")
		if status != http.StatusOK {
			t.Fatalf("status %d, want 200: %s", status, raw)
		}
		if len(f.snd.cmds) != beforeCmds+1 {
			t.Fatalf("commands %d, want %d", len(f.snd.cmds), beforeCmds+1)
		}
		assertUserRestart(t, f.snd.cmds[len(f.snd.cmds)-1], "worker")
		row := f.apiAction(t, "worker")
		if row.Origin != store.ActionOriginAPI || row.Outcome != store.ActionSucceeded {
			t.Fatalf("row %+v", row)
		}
		if row.ApprovedBy == nil || *row.ApprovedBy != f.user.ID {
			t.Fatalf("actor %v", row.ApprovedBy)
		}
		aud := f.audits(t)
		if len(aud) != beforeAudits+1 {
			t.Fatalf("audit entries %d, want %d", len(aud), beforeAudits+1)
		}
		if aud[0].Trigger != audit.TriggerAPI || aud[0].Result != "ok" || aud[0].ActorKind != audit.ActorUser {
			t.Fatalf("audit %+v", aud[0])
		}
		if aud[0].Target != f.host.Name+"/worker" {
			t.Fatalf("target %q", aud[0].Target)
		}
	})

	t.Run("renamed ingress is not refused by the server", func(t *testing.T) {
		before := len(f.snd.cmds)
		status, raw := f.post(t, f.admin, "renamed")
		if status != http.StatusOK {
			t.Fatalf("status %d, want 200: %s", status, raw)
		}
		if len(f.snd.cmds) != before+1 {
			t.Fatalf("renamed ingress was not sent")
		}
		assertUserRestart(t, f.snd.cmds[len(f.snd.cmds)-1], "renamed")
	})

	t.Run("agent refusal", func(t *testing.T) {
		f.snd.result = &agentv1.CommandResult{Error: "refused: host mode is observe"}
		t.Cleanup(func() { f.snd.result = nil })
		before := len(f.snd.cmds)
		status, raw := f.post(t, f.admin, "quiet")
		if status != http.StatusConflict {
			t.Fatalf("status %d, want 409: %s", status, raw)
		}
		if got := errorText(t, raw); got != "refused: host mode is observe" {
			t.Fatalf("error %q", got)
		}
		if len(f.snd.cmds) != before+1 {
			t.Fatalf("agent refusal never reached the agent")
		}
		row := f.apiAction(t, "quiet")
		if row.Outcome != store.ActionFailed || row.Detail != "refused: host mode is observe" {
			t.Fatalf("row %+v", row)
		}
	})

	t.Run("hourly limit", func(t *testing.T) {
		hostID := f.host.ID
		for range 3 {
			if _, err := f.e.st.InsertAction(ctx, store.AIAction{
				OrgID: f.org.ID, HostID: &hostID, ContainerID: "busy",
				Kind: "restart_container", Level: "act", Origin: store.ActionOriginAuto, Outcome: store.ActionSent,
			}); err != nil {
				t.Fatal(err)
			}
		}
		before := len(f.snd.cmds)
		beforeAudits := len(f.audits(t))
		status, raw := f.post(t, f.admin, "busy")
		if status != http.StatusTooManyRequests {
			t.Fatalf("status %d, want 429: %s", status, raw)
		}
		if got := errorText(t, raw); got != "restart limit reached" {
			t.Fatalf("error %q", got)
		}
		if len(f.snd.cmds) != before {
			t.Fatalf("over-limit restart sent a command")
		}
		n, err := f.e.st.CountRecentRestarts(ctx, f.org.ID, "busy", time.Now().Add(-time.Hour))
		if err != nil || n != 3 {
			t.Fatalf("count = %d, err %v, want 3", n, err)
		}
		aud := f.audits(t)
		if len(aud) != beforeAudits+1 {
			t.Fatalf("audit entries %d, want %d", len(aud), beforeAudits+1)
		}
		if aud[0].Trigger != audit.TriggerUI || !strings.Contains(aud[0].Result, "restart limit reached") {
			t.Fatalf("audit %+v", aud[0])
		}
	})

	t.Run("token creator disabled before send", func(t *testing.T) {
		f.snd.connected = true
		before := len(f.snd.cmds)
		f.e.api.restartRecheck = func(ctx context.Context, p Principal) error {
			if _, err := f.e.st.Pool().Exec(ctx, `UPDATE users SET disabled_at = now() WHERE id = $1`, f.user.ID); err != nil {
				return err
			}
			return f.e.api.recheckToken(ctx, p)
		}
		t.Cleanup(func() {
			f.e.api.restartRecheck = nil
			if _, err := f.e.st.Pool().Exec(context.Background(), `UPDATE users SET disabled_at = NULL WHERE id = $1`, f.user.ID); err != nil {
				t.Errorf("restore creator: %v", err)
			}
		})
		status, raw := f.post(t, restartTok, "gate")
		if status != http.StatusUnauthorized {
			t.Fatalf("status %d, want 401: %s", status, raw)
		}
		if got := errorText(t, raw); got != "invalid API token" {
			t.Fatalf("error %q", got)
		}
		if len(f.snd.cmds) != before {
			t.Fatal("disabled creator was sent a command")
		}
		row := f.apiAction(t, "gate")
		if row.Outcome != store.ActionRefused || row.Detail != "invalid API token" {
			t.Fatalf("row %+v", row)
		}
		aud := f.audits(t)
		if len(aud) == 0 || aud[0].Result != "refused: invalid API token" || aud[0].Trigger != audit.TriggerAPI {
			t.Fatalf("audit %+v", aud)
		}
	})

	t.Run("session admin demoted before send", func(t *testing.T) {
		f.snd.connected = true
		before := len(f.snd.cmds)
		f.e.api.restartRecheck = func(ctx context.Context, p Principal) error {
			if _, err := f.e.st.Pool().Exec(ctx, `UPDATE users SET role = 'member' WHERE id = $1`, f.user.ID); err != nil {
				return err
			}
			return f.e.api.recheckToken(ctx, p)
		}
		t.Cleanup(func() {
			f.e.api.restartRecheck = nil
			if _, err := f.e.st.Pool().Exec(context.Background(), `UPDATE users SET role = 'admin' WHERE id = $1`, f.user.ID); err != nil {
				t.Errorf("restore role: %v", err)
			}
		})
		status, raw := f.post(t, f.admin, "demote")
		if status != http.StatusUnauthorized {
			t.Fatalf("status %d, want 401: %s", status, raw)
		}
		if got := errorText(t, raw); got != "session no longer valid" {
			t.Fatalf("error %q", got)
		}
		if len(f.snd.cmds) != before {
			t.Fatal("demoted session was sent a command")
		}
		row := f.apiAction(t, "demote")
		if row.Outcome != store.ActionRefused || row.Detail != "session no longer valid" {
			t.Fatalf("row %+v", row)
		}
		aud := f.audits(t)
		if len(aud) == 0 || aud[0].Result != "refused: session no longer valid" || aud[0].Trigger != audit.TriggerUI {
			t.Fatalf("audit %+v", aud)
		}
	})

	t.Run("recheck store error", func(t *testing.T) {
		f.snd.connected = true
		before := len(f.snd.cmds)
		f.e.api.restartRecheck = func(context.Context, Principal) error {
			return errors.New("database unavailable")
		}
		t.Cleanup(func() { f.e.api.restartRecheck = nil })
		status, raw := f.post(t, f.admin, "storeerr")
		if status != http.StatusServiceUnavailable {
			t.Fatalf("status %d, want 503: %s", status, raw)
		}
		if got := errorText(t, raw); got != "try again" || strings.Contains(got, "invalid API token") {
			t.Fatalf("error %q", got)
		}
		if len(f.snd.cmds) != before {
			t.Fatal("store error was sent a command")
		}
		row := f.apiAction(t, "storeerr")
		if row.Outcome != store.ActionFailed || row.Detail != "creator could not be rechecked" {
			t.Fatalf("row %+v", row)
		}
		aud := f.audits(t)
		if len(aud) == 0 || aud[0].Result != "failed: creator could not be rechecked" {
			t.Fatalf("audit %+v", aud)
		}
	})

	t.Run("agent error truncated on a rune boundary", func(t *testing.T) {
		f.snd.connected = true
		msg := strings.Repeat("a", 299) + "ä extra"
		f.snd.result = &agentv1.CommandResult{Error: msg}
		t.Cleanup(func() { f.snd.result = nil })
		status, raw := f.post(t, f.admin, "edge")
		want := strings.Repeat("a", 299)
		if status != http.StatusConflict {
			t.Fatalf("status %d, want 409: %s", status, raw)
		}
		if got := errorText(t, raw); got != want || !utf8.ValidString(got) {
			t.Fatalf("error %q", got)
		}
		row := f.apiAction(t, "edge")
		if row.Detail != want || !utf8.ValidString(row.Detail) {
			t.Fatalf("detail %q", row.Detail)
		}
	})

	t.Run("disconnected host", func(t *testing.T) {
		f.snd.connected = false
		before := len(f.snd.cmds)
		beforeAudits := len(f.audits(t))
		status, raw := f.post(t, f.admin, "idle")
		if status != http.StatusServiceUnavailable {
			t.Fatalf("status %d, want 503: %s", status, raw)
		}
		if got := errorText(t, raw); got != "host not connected" {
			t.Fatalf("error %q", got)
		}
		if len(f.snd.cmds) != before {
			t.Fatalf("disconnected host was sent a command")
		}
		aud := f.audits(t)
		if len(aud) != beforeAudits+1 {
			t.Fatalf("audit entries %d, want %d", len(aud), beforeAudits+1)
		}
		if aud[0].Result != "failed: host not connected" || aud[0].Trigger != audit.TriggerUI {
			t.Fatalf("audit %+v", aud[0])
		}
	})
}
