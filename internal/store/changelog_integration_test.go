//go:build integration

package store_test

import (
	"context"
	"strings"
	"testing"

	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/store/storetest"
)

func TestImageUpdateChangelog(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, h := seedOrgHost(t, s)

	longSource := "https://example.com/" + strings.Repeat("a", 400)
	runeVersion := strings.Repeat("v", 299) + "é" + "tail"

	cases := []struct {
		id, source, version, wantSource, wantVersion string
	}{
		{"c-valid", "https://github.com/acme/app", "1.2.3", "https://github.com/acme/app", "1.2.3"},
		{"c-http", "http://example.com/app", "1.2.3", "", "1.2.3"},
		{"c-user", "https://user:pass@example.com/app", "1", "", "1"},
		{"c-long", longSource, runeVersion, longSource[:300], strings.Repeat("v", 299)},
		// A registry controls these labels. PostgreSQL refuses NUL in text, which
		// would fail the whole upsert; a value with a control character is dropped.
		{"c-nul-version", "https://github.com/acme/app", "1.2.3\x00", "https://github.com/acme/app", ""},
		{"c-ctrl-version", "https://github.com/acme/app", "1.2\n3", "https://github.com/acme/app", ""},
		{"c-nul-source", "https://example.com/a\x00b", "1.0", "", "1.0"},
	}
	for _, tc := range cases {
		u := store.ImageUpdate{
			OrgID: org.ID, HostID: h.ID, ContainerID: tc.id, Image: "app:1",
			RunningDigest: "sha256:run", CandidateDigest: "sha256:cand",
			Decision: "wait", Reason: "young",
			SourceURL: tc.source, Version: tc.version,
		}
		if err := s.UpsertImageUpdate(ctx, u); err != nil {
			t.Fatalf("%s: upsert: %v", tc.id, err)
		}
		got, err := s.GetImageUpdate(ctx, org.ID, h.ID, tc.id)
		if err != nil {
			t.Fatalf("%s: get: %v", tc.id, err)
		}
		if got.Decision != "wait" || got.CandidateDigest != "sha256:cand" {
			t.Fatalf("%s: candidate rejected: %+v", tc.id, got)
		}
		if got.SourceURL != tc.wantSource || got.Version != tc.wantVersion {
			t.Fatalf("%s: source=%q version=%q, want source=%q version=%q", tc.id, got.SourceURL, got.Version, tc.wantSource, tc.wantVersion)
		}
	}

	// Only decisions of containers that exist are listed.
	cs := make([]store.Container, 0, len(cases))
	for _, tc := range cases {
		cs = append(cs, store.Container{ContainerID: tc.id, Name: tc.id})
	}
	if err := s.ReplaceContainers(ctx, org.ID, h.ID, cs, true); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListImageUpdates(ctx, org.ID, h.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != len(cases) {
		t.Fatalf("list=%d, want %d", len(list), len(cases))
	}
}
