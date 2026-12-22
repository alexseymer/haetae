package updates

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
	"github.com/alexseymer/haetae/internal/store"
)

type policySender struct {
	mu        sync.Mutex
	cmds      []*agentv1.Command
	connected bool
}

func (s *policySender) Connected(uuid.UUID) bool { return s.connected }

func (s *policySender) Send(_ context.Context, _ uuid.UUID, cmd *agentv1.Command) (*agentv1.CommandResult, error) {
	s.mu.Lock()
	s.cmds = append(s.cmds, cmd)
	s.mu.Unlock()
	return &agentv1.CommandResult{}, nil
}

func (s *policySender) updates() []*agentv1.UpdateService {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*agentv1.UpdateService
	for _, c := range s.cmds {
		if u := c.GetUpdateService(); u != nil {
			out = append(out, u)
		}
	}
	return out
}

type policyStore struct {
	auto       bool
	updates    []store.ImageUpdate
	host       store.Host
	containers map[string]store.Container
	policy     store.UpdatePolicy
	blocked    bool
	runs       []store.UpdateRun
	getPolicyN int
}

func (p *policyStore) ListOrgIDs(context.Context) ([]uuid.UUID, error) {
	return []uuid.UUID{p.host.OrgID}, nil
}
func (p *policyStore) OrgAutoPull(context.Context, uuid.UUID) (bool, error) { return p.auto, nil }
func (p *policyStore) ListImageUpdatesByDecision(_ context.Context, _ uuid.UUID, decisions []string) ([]store.ImageUpdate, error) {
	want := map[string]bool{}
	for _, d := range decisions {
		want[d] = true
	}
	var out []store.ImageUpdate
	for _, u := range p.updates {
		if want[u.Decision] {
			out = append(out, u)
		}
	}
	return out, nil
}
func (p *policyStore) UpsertImageUpdate(context.Context, store.ImageUpdate) error { return nil }
func (p *policyStore) MarkImagePull(context.Context, uuid.UUID, uuid.UUID, string, string, bool) error {
	return nil
}
func (p *policyStore) GetHost(context.Context, uuid.UUID, uuid.UUID) (store.Host, error) {
	return p.host, nil
}
func (p *policyStore) ContainerByID(_ context.Context, _ uuid.UUID, id string) (store.Container, error) {
	ct, ok := p.containers[id]
	if !ok {
		return store.Container{}, store.ErrNotFound
	}
	return ct, nil
}
func (p *policyStore) GetUpdatePolicy(context.Context, uuid.UUID, uuid.UUID, string) (store.UpdatePolicy, error) {
	p.getPolicyN++
	return p.policy, nil
}
func (p *policyStore) UpdateBlocked(context.Context, uuid.UUID, uuid.UUID, string, string, string) (bool, error) {
	return p.blocked, nil
}
func (p *policyStore) CreateUpdateRun(_ context.Context, in store.UpdateRun) (store.UpdateRun, bool, error) {
	if in.ID == uuid.Nil {
		in.ID = uuid.New()
	}
	in.Status = store.UpdatePending
	p.runs = append(p.runs, in)
	return in, true, nil
}
func (p *policyStore) ApplyUpdateEvent(_ context.Context, _, _, id uuid.UUID, status, detail string) (store.UpdateRun, bool, error) {
	for i := range p.runs {
		if p.runs[i].ID == id {
			p.runs[i].Status = status
			p.runs[i].Detail = detail
			return p.runs[i], true, nil
		}
	}
	return store.UpdateRun{}, false, store.ErrNotFound
}

func policyFixture() (*policyStore, *policySender, store.ImageUpdate) {
	org := uuid.MustParse("11111111-1111-1111-1111-111111111111")
	hostID := uuid.MustParse("22222222-2222-2222-2222-222222222222")
	digest := "sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	running := "sha256:" + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	u := store.ImageUpdate{
		OrgID: org, HostID: hostID, ContainerID: "c1", Image: "nginx:1.2.3",
		RunningDigest: running, CandidateDigest: digest,
		Decision: DecisionEligible, Version: "1.2.4",
	}
	st := &policyStore{
		auto:    false,
		updates: []store.ImageUpdate{u},
		host: store.Host{
			ID: hostID, OrgID: org, Name: "box",
			Info: store.HostInfo{Mode: "deploy"},
		},
		containers: map[string]store.Container{
			"c1": {HostID: hostID, ContainerID: "c1", Stack: "shop", Health: "healthy", ImageVersion: "1.2.3"},
		},
		policy: store.UpdatePolicy{
			OrgID: org, HostID: hostID, Stack: "shop",
			Mode: store.UpdatePolicyAuto, PatchOnly: true,
		},
	}
	return st, &policySender{connected: true}, u
}

func tickPolicy(st *policyStore, snd *policySender) *Loop {
	l := NewLoop(st, snd, nil)
	l.Now = func() time.Time { return time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC) }
	l.tick(context.Background())
	return l
}

func TestPolicyHappyPathSendsRequireHealthCheck(t *testing.T) {
	st, snd, _ := policyFixture()
	tickPolicy(st, snd)
	got := snd.updates()
	if len(got) != 1 {
		t.Fatalf("commands %d, want 1", len(got))
	}
	if !got[0].GetRequireHealthCheck() {
		t.Fatal("RequireHealthCheck not set")
	}
	if len(st.runs) != 1 || st.runs[0].Trigger != store.UpdateTriggerPolicy || st.runs[0].StartedBy != nil {
		t.Fatalf("run %+v", st.runs)
	}
	if st.getPolicyN < 2 {
		t.Fatalf("policy reads %d, want re-read before create", st.getPolicyN)
	}
}

func TestPolicyAutoPullOffStillUpdates(t *testing.T) {
	st, snd, _ := policyFixture()
	st.auto = false
	tickPolicy(st, snd)
	if n := len(snd.updates()); n != 1 {
		t.Fatalf("auto_pull off sent %d updates, want 1", n)
	}
	snd.mu.Lock()
	defer snd.mu.Unlock()
	for _, c := range snd.cmds {
		if c.GetPullImage() != nil {
			t.Fatal("auto_pull off still pulled")
		}
	}
}

func TestPolicyTwoContainersOneStackStartsOne(t *testing.T) {
	st, snd, u := policyFixture()
	u2 := u
	u2.ContainerID = "c2"
	st.updates = append(st.updates, u2)
	st.containers["c2"] = store.Container{HostID: u.HostID, ContainerID: "c2", Stack: "shop", Health: "healthy", ImageVersion: "1.2.3"}
	tickPolicy(st, snd)
	if n := len(snd.updates()); n != 1 {
		t.Fatalf("started %d, want 1", n)
	}
}

func TestPolicyRule1Decision(t *testing.T) {
	st, snd, _ := policyFixture()
	st.updates[0].Decision = DecisionEligibleCriticalFix
	tickPolicy(st, snd)
	if n := len(snd.updates()); n != 0 {
		t.Fatalf("critical fix started %d", n)
	}
	st, snd, _ = policyFixture()
	st.updates[0].CandidateDigest = ""
	tickPolicy(st, snd)
	if n := len(snd.updates()); n != 0 {
		t.Fatalf("empty digest started %d", n)
	}
}

func TestPolicyRule2Container(t *testing.T) {
	st, snd, _ := policyFixture()
	delete(st.containers, "c1")
	tickPolicy(st, snd)
	if n := len(snd.updates()); n != 0 {
		t.Fatalf("missing container started %d", n)
	}
	st, snd, _ = policyFixture()
	ct := st.containers["c1"]
	ct.Stack = ""
	st.containers["c1"] = ct
	tickPolicy(st, snd)
	if n := len(snd.updates()); n != 0 {
		t.Fatalf("no stack started %d", n)
	}
	st, snd, _ = policyFixture()
	ct = st.containers["c1"]
	ct.Health = "unhealthy"
	st.containers["c1"] = ct
	tickPolicy(st, snd)
	if n := len(snd.updates()); n != 0 {
		t.Fatalf("unhealthy started %d", n)
	}
}

func TestPolicyRule3PolicyWindowPause(t *testing.T) {
	st, snd, _ := policyFixture()
	st.policy.Mode = store.UpdatePolicyManual
	tickPolicy(st, snd)
	if n := len(snd.updates()); n != 0 {
		t.Fatalf("manual started %d", n)
	}
	st, snd, _ = policyFixture()
	st.policy.Paused = true
	tickPolicy(st, snd)
	if n := len(snd.updates()); n != 0 {
		t.Fatalf("paused started %d", n)
	}
	st, snd, _ = policyFixture()
	st.policy.Window = "01:00-02:00"
	tickPolicy(st, snd)
	if n := len(snd.updates()); n != 0 {
		t.Fatalf("outside window started %d", n)
	}
	st, snd, _ = policyFixture()
	st.policy.Window = "not-a-window"
	tickPolicy(st, snd)
	if n := len(snd.updates()); n != 0 {
		t.Fatalf("malformed window started %d", n)
	}
}

func TestPolicyRule4PatchOnly(t *testing.T) {
	st, snd, _ := policyFixture()
	st.updates[0].Version = "1.3.0"
	tickPolicy(st, snd)
	if n := len(snd.updates()); n != 0 {
		t.Fatalf("minor bump started %d", n)
	}
}

func TestPolicyRule5Host(t *testing.T) {
	st, snd, _ := policyFixture()
	st.host.Info.Mode = "observe"
	tickPolicy(st, snd)
	if n := len(snd.updates()); n != 0 {
		t.Fatalf("observe started %d", n)
	}
	st, snd, _ = policyFixture()
	now := time.Now()
	st.host.RevokedAt = &now
	tickPolicy(st, snd)
	if n := len(snd.updates()); n != 0 {
		t.Fatalf("revoked started %d", n)
	}
	st, snd, _ = policyFixture()
	snd.connected = false
	tickPolicy(st, snd)
	if n := len(snd.updates()); n != 0 {
		t.Fatalf("offline started %d", n)
	}
	if len(st.runs) != 0 {
		t.Fatalf("offline created a run: %+v", st.runs)
	}
}

func TestPolicyRule6Blocked(t *testing.T) {
	st, snd, _ := policyFixture()
	st.blocked = true
	tickPolicy(st, snd)
	if n := len(snd.updates()); n != 0 {
		t.Fatalf("blocked started %d", n)
	}
}
