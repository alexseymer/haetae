//go:build integration

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/alexseymer/haetae/internal/audit"
	"github.com/alexseymer/haetae/internal/auth"
	"github.com/alexseymer/haetae/internal/store"
)

func TestUpdatePolicyAPI(t *testing.T) {
	e := newEnv(t)
	org, admin := e.addOrgWithUser("policy-org", "admin@policy.test", "admin")
	hash, err := auth.HashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := e.st.CreateUser(ctx, org.ID, "member@policy.test", hash, "member"); err != nil {
		t.Fatal(err)
	}
	member := e.newClient()
	if s := member.post("/api/login", map[string]string{"email": "member@policy.test", "password": testPassword}, nil); s != http.StatusOK {
		t.Fatalf("member login %d", s)
	}
	host := e.addHost(org.ID, "box")
	if err := e.st.ReplaceContainers(ctx, org.ID, host.ID, []store.Container{
		{ContainerID: "web", Name: "web", Stack: "shop", Image: "nginx:1.2.3", State: "running", Health: "healthy"},
	}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.MarkConnected(ctx, host.ID, store.HostInfo{Mode: "deploy", Hostname: "box.example"}, time.Now()); err != nil {
		t.Fatal(err)
	}

	listPath := "/api/hosts/" + host.ID.String() + "/update-policies"
	putPath := "/api/hosts/" + host.ID.String() + "/stacks/shop/update-policy"

	var listed struct {
		Policies []map[string]any `json:"policies"`
	}
	if s := member.get(listPath, &listed); s != http.StatusOK {
		t.Fatalf("member list %d", s)
	}
	if len(listed.Policies) != 0 {
		t.Fatalf("empty list %+v", listed.Policies)
	}

	if s, _, _ := member.do(http.MethodPut, putPath, map[string]any{"mode": "auto"}); s != http.StatusForbidden {
		t.Fatalf("member put %d", s)
	}

	updPlain, _ := e.newToken("admin@policy.test", "update", time.Hour)
	upd := e.tokenClient(updPlain)
	if s, _, _ := upd.do(http.MethodPut, putPath, map[string]any{"mode": "auto"}); s != http.StatusForbidden {
		t.Fatalf("update token put %d", s)
	}

	if s, _, raw := admin.do(http.MethodPut, putPath, map[string]any{"mode": "sometimes"}); s != http.StatusBadRequest {
		t.Fatalf("bad mode %d %s", s, raw)
	}
	if s, _, raw := admin.do(http.MethodPut, putPath, map[string]any{"mode": "auto", "window": "9:00-17:00"}); s != http.StatusBadRequest {
		t.Fatalf("bad window %d %s", s, raw)
	}
	if s, _, raw := admin.do(http.MethodPut, "/api/hosts/"+host.ID.String()+"/stacks/missing/update-policy", map[string]any{"mode": "manual"}); s != http.StatusNotFound {
		t.Fatalf("missing stack %d %s", s, raw)
	}

	if _, err := e.st.MarkConnected(ctx, host.ID, store.HostInfo{Mode: "observe", Hostname: "box.example"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if s, _, raw := admin.do(http.MethodPut, putPath, map[string]any{"mode": "auto"}); s != http.StatusConflict || !strings.Contains(string(raw), "host is not in deploy mode") {
		t.Fatalf("observe auto %d %s", s, raw)
	}
	if _, err := e.st.MarkConnected(ctx, host.ID, store.HostInfo{Mode: "deploy", Hostname: "box.example"}, time.Now()); err != nil {
		t.Fatal(err)
	}

	var stored map[string]any
	status, _, raw := admin.do(http.MethodPut, putPath, map[string]any{"mode": "auto", "window": "09:00-17:00"})
	if status != http.StatusOK {
		t.Fatalf("put %d %s", status, raw)
	}
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	if stored["mode"] != "auto" || stored["patchOnly"] != true || stored["window"] != "09:00-17:00" {
		t.Fatalf("stored %+v", stored)
	}

	if s := admin.get(listPath, &listed); s != http.StatusOK || len(listed.Policies) != 1 {
		t.Fatalf("list after put %d %+v", s, listed)
	}

	// The Stack is removed from the host: its policy can still be switched
	// off, but not set to auto.
	if err := e.st.ReplaceContainers(ctx, org.ID, host.ID, nil, true); err != nil {
		t.Fatal(err)
	}
	if s, _, raw := admin.do(http.MethodPut, putPath, map[string]any{"mode": "auto"}); s != http.StatusNotFound {
		t.Fatalf("auto for a removed stack %d %s", s, raw)
	}
	if s, _, raw := admin.do(http.MethodPut, putPath, map[string]any{"mode": "manual"}); s != http.StatusOK {
		t.Fatalf("manual for a removed stack %d %s", s, raw)
	}

	aud, err := e.st.ListAuditLogs(ctx, org.ID, store.AuditFilter{ActionKind: audit.ActionSettingChange, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range aud {
		if row.Target == host.Name+"/shop" && strings.Contains(string(row.Detail), `"mode": "auto"`) {
			found = true
		}
	}
	if !found {
		t.Fatalf("audit missing: %+v", aud)
	}
}
