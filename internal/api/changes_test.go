//go:build integration

package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/alexseymer/haetae/internal/changes"
	"github.com/alexseymer/haetae/internal/store"
)

func TestHostChangesBaselineJSONAndText(t *testing.T) {
	e := newEnv(t)
	org, admin := e.addOrgWithUser("chg-api-org", "admin@chgapi.test", "admin")
	host := e.addHost(org.ID, "chg-host")
	path := "/api/hosts/" + host.ID.String() + "/changes"

	var base map[string]any
	if s := admin.get(path, &base); s != http.StatusOK {
		t.Fatalf("baseline: %d", s)
	}
	if base["baseline"] != true || len(base["changes"].([]any)) != 0 {
		t.Fatalf("baseline body = %v", base)
	}
	status, hdr, body := admin.do(http.MethodGet, path+"?format=text", nil)
	if status != http.StatusOK || string(body) != "No earlier snapshot yet: the first one is the baseline." {
		t.Fatalf("baseline text: %d %q", status, body)
	}
	if ct := hdr.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("baseline text content type %q", ct)
	}
}

func TestHostChangesReportsNewContainerJSONAndText(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	org, admin := e.addOrgWithUser("chg-new-org", "admin@chgnew.test", "admin")
	host := e.addHost(org.ID, "chg-new-host")
	path := "/api/hosts/" + host.ID.String() + "/changes"

	now := time.Now().UTC()
	if err := e.st.SaveHostSnapshot(ctx, org.ID, host.ID, changes.Snapshot{
		Version: 1, TakenAt: now.Add(-2 * time.Hour), DiskUsedPct: -1,
		Containers: []changes.Container{{Name: "web", Image: "nginx:1", State: "running", Ports: []changes.Port{}}},
		Findings:   []string{},
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ReplaceContainers(ctx, org.ID, host.ID, []store.Container{
		{ContainerID: "ctr1", Name: "web", Image: "nginx:1", State: "running"},
		{ContainerID: "ctr2", Name: "db", Image: "postgres:16", State: "running"},
	}, true); err != nil {
		t.Fatal(err)
	}

	var out struct {
		Baseline bool             `json:"baseline"`
		Changes  []changes.Change `json:"changes"`
	}
	if s := admin.get(path, &out); s != http.StatusOK {
		t.Fatalf("changes: %d", s)
	}
	if out.Baseline {
		t.Fatal("baseline = true with a stored snapshot")
	}
	found := false
	for _, c := range out.Changes {
		if c.Kind == changes.KindContainerNew && c.Container == "db" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no container_new for db in %+v", out.Changes)
	}

	// since: the stored snapshot at or before now-1h is the one from two hours ago.
	var since struct {
		Changes []changes.Change `json:"changes"`
	}
	if s := admin.get(path+"?since="+now.Add(-time.Hour).Format(time.RFC3339), &since); s != http.StatusOK {
		t.Fatalf("since: %d", s)
	}
	if len(since.Changes) != len(out.Changes) {
		t.Fatalf("since returned %d changes, default %d", len(since.Changes), len(out.Changes))
	}

	status, hdr, body := admin.do(http.MethodGet, path+"?format=text", nil)
	if status != http.StatusOK {
		t.Fatalf("text: %d", status)
	}
	if ct := hdr.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("text content type %q", ct)
	}
	if want := changes.Text(out.Changes); string(body) != want {
		t.Fatalf("text body %q, want the JSON changes as text %q", body, want)
	}

	if s := admin.get(path+"?since=yesterday", nil); s != http.StatusBadRequest {
		t.Fatalf("bad since: %d", s)
	}
}

func TestHostChangesOtherOrgIs404(t *testing.T) {
	e := newEnv(t)
	org, _ := e.addOrgWithUser("chg-own-org", "admin@chgown.test", "admin")
	_, other := e.addOrgWithUser("chg-foreign-org", "admin@chgforeign.test", "admin")
	host := e.addHost(org.ID, "chg-own-host")

	if s := other.get("/api/hosts/"+host.ID.String()+"/changes", nil); s != http.StatusNotFound {
		t.Fatalf("other org: %d", s)
	}
}
