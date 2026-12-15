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

func TestVulnExceptionMatches(t *testing.T) {
	host := uuid.MustParse("22222222-2222-2222-2222-222222222222")
	other := uuid.MustParse("33333333-3333-3333-3333-333333333333")
	img := "sha256:a"
	cases := []struct {
		name  string
		e     store.VulnException
		vuln  string
		image string
		host  uuid.UUID
		want  bool
	}{
		{"global record matches any finding", store.VulnException{VulnID: "CVE-1"}, "CVE-1", "sha256:x", host, true},
		{"vuln id is case-insensitive", store.VulnException{VulnID: "cve-1"}, "CVE-1", "sha256:x", host, true},
		{"other vuln id does not match", store.VulnException{VulnID: "CVE-1"}, "CVE-2", "sha256:x", host, false},
		{"image record matches its image", store.VulnException{VulnID: "CVE-1", ImageID: &img}, "CVE-1", "sha256:a", host, true},
		{"image record does not match another image", store.VulnException{VulnID: "CVE-1", ImageID: &img}, "CVE-1", "sha256:b", host, false},
		{"host record matches its host", store.VulnException{VulnID: "CVE-1", HostID: &host}, "CVE-1", "sha256:x", host, true},
		{"host record does not match another host", store.VulnException{VulnID: "CVE-1", HostID: &host}, "CVE-1", "sha256:x", other, false},
		{"image and host record needs both", store.VulnException{VulnID: "CVE-1", ImageID: &img, HostID: &host}, "CVE-1", "sha256:a", other, false},
	}
	for _, c := range cases {
		if got := c.e.Matches(c.vuln, c.image, c.host); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestVulnExceptionStopsCoveringAt(t *testing.T) {
	expires := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	before := expires.Add(-time.Hour)
	after := expires.Add(time.Hour)

	if got := (store.VulnException{ExpiresAt: expires}).StopsCoveringAt(); !got.Equal(expires) {
		t.Errorf("active record: got %v, want expiry %v", got, expires)
	}
	if got := (store.VulnException{ExpiresAt: expires, RevokedAt: &before}).StopsCoveringAt(); !got.Equal(before) {
		t.Errorf("revoked before expiry: got %v, want revocation %v", got, before)
	}
	if got := (store.VulnException{ExpiresAt: expires, RevokedAt: &after}).StopsCoveringAt(); !got.Equal(expires) {
		t.Errorf("revoked after expiry: got %v, want expiry %v", got, expires)
	}
}

func TestEndedVulnExceptionsForOrgWindow(t *testing.T) {
	s, org, _, u := seedException(t)
	ctx := context.Background()
	scoped := s.ForOrg(org.ID)
	now := time.Now().UTC().Truncate(time.Second)
	since := now.Add(-time.Hour)
	minutes := func(m int) time.Time { return now.Add(time.Duration(m) * time.Minute) }
	at := func(t time.Time) *time.Time { return &t }

	create := func(st *store.Store, orgID uuid.UUID, vuln string, expires time.Time, revoked *time.Time) uuid.UUID {
		t.Helper()
		v, err := st.CreateVulnException(ctx, store.VulnException{
			OrgID: orgID, VulnID: vuln, Reason: "accepted for the test", CreatedBy: u.ID, ExpiresAt: expires,
		})
		if err != nil {
			t.Fatal(err)
		}
		if revoked != nil {
			if err := st.RevokeVulnException(ctx, v.ID, *revoked); err != nil {
				t.Fatal(err)
			}
		}
		return v.ID
	}
	future := now.Add(24 * time.Hour)
	want := map[string]uuid.UUID{
		// Expired inside (since, now].
		"CVE-EXP-IN": create(scoped, org.ID, "CVE-EXP-IN", minutes(-30), nil),
		// Expired exactly at now: included.
		"CVE-EXP-NOW": create(scoped, org.ID, "CVE-EXP-NOW", now, nil),
		// Revoked inside the window while still in date.
		"CVE-REV-IN": create(scoped, org.ID, "CVE-REV-IN", future, at(minutes(-10))),
		// Expiry came before the revocation: it stopped at expiry, inside the window.
		"CVE-REV-LATE": create(scoped, org.ID, "CVE-REV-LATE", minutes(-30), at(minutes(-10))),
		// Revoked inside the window although it expires later.
		"CVE-REV-FUTURE": create(scoped, org.ID, "CVE-REV-FUTURE", future, at(minutes(-5))),
	}
	// Outside the window or still covering: not returned.
	create(scoped, org.ID, "CVE-EXP-SINCE", since, nil)                                 // expired exactly at since
	create(scoped, org.ID, "CVE-EXP-FUTURE", future, nil)                               // still active
	create(scoped, org.ID, "CVE-REV-BEFORE", minutes(-30), at(since.Add(-time.Minute))) // revoked before the window
	create(scoped, org.ID, "CVE-EXP-EARLY", since.Add(-time.Hour), nil)                 // expired long before the window

	// Another organisation's record never appears.
	otherOrg, err := s.CreateOrg(ctx, "ended-other")
	if err != nil {
		t.Fatal(err)
	}
	create(s.ForOrg(otherOrg.ID), otherOrg.ID, "CVE-FOREIGN", minutes(-20), nil)

	got, err := s.EndedVulnExceptionsForOrg(ctx, org.ID, since, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("got %d ended records, want %d: %+v", len(got), len(want), got)
	}
	for _, e := range got {
		if e.VulnID == "CVE-FOREIGN" {
			t.Fatalf("another organisation's record returned: %+v", e)
		}
		id, ok := want[e.VulnID]
		if !ok || id != e.ID {
			t.Errorf("unexpected ended record %s (%s)", e.VulnID, e.ID)
		}
	}
}
