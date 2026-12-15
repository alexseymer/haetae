//go:build integration

package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/store/storetest"
)

// seedException makes an organisation with a host and an administrator who
// can own accepted risks, and returns a store scoped to that organisation.
func seedException(t *testing.T) (*store.Store, store.Org, store.Host, store.User) {
	t.Helper()
	s := storetest.New(t)
	org, host := seedOrgHost(t, s)
	u, err := s.CreateUser(context.Background(), org.ID, uuid.NewString()+"@vuln-exc.test", "hash", "admin")
	if err != nil {
		t.Fatal(err)
	}
	return s, org, host, u
}

func TestVulnExceptionCreateListRevoke(t *testing.T) {
	s, org, _, u := seedException(t)
	ctx := context.Background()
	scoped := s.ForOrg(org.ID)
	now := time.Now()

	img := "sha256:abc"
	created, err := scoped.CreateVulnException(ctx, store.VulnException{
		OrgID: org.ID, VulnID: "CVE-2026-0001", ImageID: &img,
		Reason: "not reachable from outside", CreatedBy: u.ID, ExpiresAt: now.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.ID == uuid.Nil || created.RevokedAt != nil || created.CreatedBy != u.ID {
		t.Fatalf("created record: %+v", created)
	}

	active, err := scoped.ListVulnExceptions(ctx, false, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 1 || active[0].ID != created.ID || active[0].Reason != "not reachable from outside" {
		t.Fatalf("active list: %+v", active)
	}

	if err := scoped.RevokeVulnException(ctx, created.ID, now); err != nil {
		t.Fatal(err)
	}
	active, err = scoped.ListVulnExceptions(ctx, false, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 0 {
		t.Fatalf("revoked record still listed as active: %+v", active)
	}
	all, err := scoped.ListVulnExceptions(ctx, true, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].RevokedAt == nil {
		t.Fatalf("revoked record not kept with revoked_at: %+v", all)
	}
	if err := scoped.RevokeVulnException(ctx, created.ID, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second revoke: got %v, want ErrNotFound", err)
	}
}

func TestExceptionSetCovers(t *testing.T) {
	s, org, host, u := seedException(t)
	ctx := context.Background()
	scoped := s.ForOrg(org.ID)
	now := time.Now()
	future := now.Add(24 * time.Hour)
	imgA, imgB := "sha256:a", "sha256:b"

	create := func(vuln string, img *string, h *uuid.UUID, expires time.Time) uuid.UUID {
		t.Helper()
		v, err := scoped.CreateVulnException(ctx, store.VulnException{
			OrgID: org.ID, VulnID: vuln, ImageID: img, HostID: h,
			Reason: "accepted for the test", CreatedBy: u.ID, ExpiresAt: expires,
		})
		if err != nil {
			t.Fatal(err)
		}
		return v.ID
	}
	global := create("CVE-G", nil, nil, future)
	perImage := create("CVE-I", &imgA, nil, future)
	perHost := create("CVE-H", nil, &host.ID, future)
	both := create("CVE-B", &imgA, &host.ID, future)
	create("CVE-E", nil, nil, now.Add(-time.Hour))
	revoked := create("CVE-R", nil, nil, future)
	if err := scoped.RevokeVulnException(ctx, revoked, now); err != nil {
		t.Fatal(err)
	}

	set, err := scoped.ActiveVulnExceptions(ctx, now)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		vuln  string
		image string
		host  uuid.UUID
		want  uuid.UUID // uuid.Nil when not covered
	}{
		{"global covers any image and host", "CVE-G", imgB, host.ID, global},
		{"global matches vuln case-insensitively", "cve-g", imgA, host.ID, global},
		{"per image covers that image", "CVE-I", imgA, host.ID, perImage},
		{"per image does not cover another image", "CVE-I", imgB, host.ID, uuid.Nil},
		{"per host covers that host", "CVE-H", imgB, host.ID, perHost},
		{"per host does not cover another host", "CVE-H", imgB, uuid.New(), uuid.Nil},
		{"image and host both must match", "CVE-B", imgA, host.ID, both},
		{"image and host: wrong host", "CVE-B", imgA, uuid.New(), uuid.Nil},
		{"image and host: wrong image", "CVE-B", imgB, host.ID, uuid.Nil},
		{"expired record does not cover", "CVE-E", imgA, host.ID, uuid.Nil},
		{"revoked record does not cover", "CVE-R", imgA, host.ID, uuid.Nil},
		{"other vulnerability is not covered", "CVE-OTHER", imgA, host.ID, uuid.Nil},
	}
	for _, c := range cases {
		got, ok := set.Covers(c.vuln, c.image, c.host)
		if c.want == uuid.Nil {
			if ok {
				t.Errorf("%s: covered by %s, want not covered", c.name, got)
			}
			continue
		}
		if !ok || got != c.want {
			t.Errorf("%s: got (%s, %v), want %s", c.name, got, ok, c.want)
		}
	}
}

func TestActiveVulnExceptionsForOrgIsOwnerPoolVariant(t *testing.T) {
	s, org, _, u := seedException(t)
	ctx := context.Background()
	now := time.Now()
	if _, err := s.ForOrg(org.ID).CreateVulnException(ctx, store.VulnException{
		OrgID: org.ID, VulnID: "CVE-OWN", Reason: "accepted for the test", CreatedBy: u.ID,
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	set, err := s.ActiveVulnExceptionsForOrg(ctx, org.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := set.Covers("CVE-OWN", "sha256:any", uuid.New()); !ok {
		t.Fatal("owner-pool variant does not see the organisation's active record")
	}
	other, err := s.ActiveVulnExceptionsForOrg(ctx, uuid.New(), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := other.Covers("CVE-OWN", "sha256:any", uuid.New()); ok {
		t.Fatal("owner-pool variant returns another organisation's record")
	}
}
