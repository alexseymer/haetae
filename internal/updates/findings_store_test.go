package updates

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/store"
)

type memFindingsStore struct {
	match    map[string]store.ImageMatchState
	vulnIDs  map[string][]string
	idsCalls int
}

func (m *memFindingsStore) key(org uuid.UUID, image string) string {
	return org.String() + "|" + image
}

func (m *memFindingsStore) ImageVulnIDs(_ context.Context, orgID uuid.UUID, imageID string, _ bool) ([]string, error) {
	m.idsCalls++
	return append([]string(nil), m.vulnIDs[m.key(orgID, imageID)]...), nil
}

func (m *memFindingsStore) GetMatchState(_ context.Context, orgID uuid.UUID, imageID string) (store.ImageMatchState, error) {
	if ms, ok := m.match[m.key(orgID, imageID)]; ok {
		return ms, nil
	}
	return store.ImageMatchState{OrgID: orgID, ImageID: imageID, Status: "none"}, nil
}

func TestRunningFindingsRequiresMatchOK(t *testing.T) {
	org := uuid.New()
	img := "sha256:running"
	st := &memFindingsStore{
		match: map[string]store.ImageMatchState{
			org.String() + "|" + img: {OrgID: org, ImageID: img, Status: store.MatchFailed, Error: "boom"},
		},
		vulnIDs: map[string][]string{
			org.String() + "|" + img: {"CVE-STALE"},
		},
	}
	l := StoreFindings{Store: st}

	got, err := l.RunningFindings(org.String(), img)
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatalf("findings = %#v, want nil when match is not ok (unknown, not clean zero)", got)
	}
	if st.idsCalls != 0 {
		t.Fatalf("ImageVulnIDs called %d times; must not read findings without MatchOK", st.idsCalls)
	}

	st.match[org.String()+"|"+img] = store.ImageMatchState{OrgID: org, ImageID: img, Status: store.MatchOK}
	got, err = l.RunningFindings(org.String(), img)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].VulnID != "CVE-STALE" {
		t.Fatalf("MatchOK findings = %#v", got)
	}
}
