package updates

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/audit"
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
	"github.com/alexseymer/haetae/internal/store"
)

// sendBound is how long one UpdateService send may take, matching the API.
const sendBound = 15 * time.Second

// Sender delivers commands to connected agents.
type Sender interface {
	Connected(hostID uuid.UUID) bool
	Send(ctx context.Context, hostID uuid.UUID, cmd *agentv1.Command) (*agentv1.CommandResult, error)
}

// Store is the persistence the loop needs.
type Store interface {
	ListOrgIDs(ctx context.Context) ([]uuid.UUID, error)
	OrgAutoPull(ctx context.Context, orgID uuid.UUID) (bool, error)
	ListImageUpdatesByDecision(ctx context.Context, orgID uuid.UUID, decisions []string) ([]store.ImageUpdate, error)
	UpsertImageUpdate(ctx context.Context, u store.ImageUpdate) error
	MarkImagePull(ctx context.Context, orgID, hostID uuid.UUID, containerID, digest string, ok bool) error
	GetHost(ctx context.Context, orgID, id uuid.UUID) (store.Host, error)
	ContainerByID(ctx context.Context, orgID uuid.UUID, containerID string) (store.Container, error)
	GetUpdatePolicy(ctx context.Context, orgID, hostID uuid.UUID, stack string) (store.UpdatePolicy, error)
	UpdateBlocked(ctx context.Context, orgID, hostID uuid.UUID, stack, containerID, toDigest string) (bool, error)
	CreateUpdateRun(ctx context.Context, in store.UpdateRun) (store.UpdateRun, bool, error)
	ApplyUpdateEvent(ctx context.Context, orgID, hostID, runID uuid.UUID, status, detail string) (store.UpdateRun, bool, error)
}

// pullRetry is the minimum gap between PullImage sends for the same
// candidate digest after a failed attempt.
const pullRetry = 6 * time.Hour

// Loop sends PullImage / ScanImage according to policy and org auto_pull.
type Loop struct {
	Store  Store
	Sender Sender
	Lookup FindingsLookup
	Audit  audit.Inserter
	Log    *slog.Logger
	Every  time.Duration
	Now    func() time.Time

	mu      sync.Mutex
	scanned map[string]time.Time // candidate digest → last ScanImage
	scanTTL time.Duration
}

// NewLoop returns a Loop. Every defaults to 1 minute.
func NewLoop(st Store, sender Sender, log *slog.Logger) *Loop {
	if log == nil {
		log = slog.Default()
	}
	return &Loop{
		Store:   st,
		Sender:  sender,
		Log:     log,
		Every:   time.Minute,
		Now:     time.Now,
		scanned: make(map[string]time.Time),
		scanTTL: 24 * time.Hour,
	}
}

func (l *Loop) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// Run ticks until ctx ends.
func (l *Loop) Run(ctx context.Context) {
	every := l.Every
	if every <= 0 {
		every = time.Minute
	}
	t := time.NewTicker(every)
	defer t.Stop()
	l.tick(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			l.tick(ctx)
		}
	}
}

func (l *Loop) tick(ctx context.Context) {
	orgs, err := l.Store.ListOrgIDs(ctx)
	if err != nil {
		l.Log.Debug("updates list orgs", "err", err)
		return
	}
	live := make(map[string]struct{})
	listingFailed := false
	for _, orgID := range orgs {
		if err := l.tickOrg(ctx, orgID, live); err != nil {
			listingFailed = true
		}
	}
	// Incomplete live set must not prune; a listing error would drop digests
	// that are still present on wait/eligible rows.
	if !listingFailed {
		l.pruneScanned(live)
	}
}

func (l *Loop) tickOrg(ctx context.Context, orgID uuid.UUID, live map[string]struct{}) error {
	auto, err := l.Store.OrgAutoPull(ctx, orgID)
	if err != nil {
		l.applyPolicies(ctx, orgID, live)
		return nil
	}
	// Re-run Decide for rows still waiting, every tick: the decision depends on
	// time (48 h) and on the candidate scan, not only on the daily report.
	waiting, err := l.Store.ListImageUpdatesByDecision(ctx, orgID, []string{DecisionWait})
	if err != nil {
		l.Log.Debug("updates list wait", "org", orgID, "err", err)
		return err
	}
	for _, u := range waiting {
		if u.CandidateDigest != "" {
			live[u.CandidateDigest] = struct{}{}
		}
		res := l.decide(ctx, u)
		if res.NeedsCandidateScan {
			l.maybeScan(ctx, u)
		}
		if res.Decision != u.Decision {
			u.Decision, u.Reason = res.Decision, res.Reason
			if err := l.Store.UpsertImageUpdate(ctx, u); err != nil {
				l.Log.Debug("updates persist decision", "host", u.HostID, "err", err)
			}
		}
	}
	// Policy updates run even when auto_pull is off: pulling and applying
	// are separate switches.
	l.applyPolicies(ctx, orgID, live)
	if !auto {
		return nil
	}
	eligible, err := l.Store.ListImageUpdatesByDecision(ctx, orgID, []string{DecisionEligible, DecisionEligibleCriticalFix})
	if err != nil {
		l.Log.Debug("updates list eligible", "org", orgID, "err", err)
		return err
	}
	for _, u := range eligible {
		if u.CandidateDigest != "" {
			live[u.CandidateDigest] = struct{}{}
		}
		l.sendPull(ctx, u)
	}
	return nil
}

// applyPolicies starts at most one automatic update per host in this tick.
// A store error or a malformed window starts nothing for that candidate.
func (l *Loop) applyPolicies(ctx context.Context, orgID uuid.UUID, live map[string]struct{}) {
	eligible, err := l.Store.ListImageUpdatesByDecision(ctx, orgID, []string{DecisionEligible})
	if err != nil {
		l.Log.Debug("updates list policy eligible", "org", orgID, "err", err)
		return
	}
	started := map[uuid.UUID]struct{}{}
	for _, u := range eligible {
		if u.CandidateDigest != "" {
			live[u.CandidateDigest] = struct{}{}
		}
		if _, done := started[u.HostID]; done {
			continue
		}
		if l.tryPolicy(ctx, u) {
			started[u.HostID] = struct{}{}
		}
	}
}

func (l *Loop) tryPolicy(ctx context.Context, u store.ImageUpdate) bool {
	if u.Decision != DecisionEligible || u.CandidateDigest == "" {
		return false
	}
	ct, err := l.Store.ContainerByID(ctx, u.OrgID, u.ContainerID)
	if err != nil {
		return false
	}
	if ct.HostID != u.HostID || ct.Stack == "" || ct.Health != "healthy" {
		return false
	}
	pol, err := l.Store.GetUpdatePolicy(ctx, u.OrgID, u.HostID, ct.Stack)
	if err != nil {
		l.Log.Debug("updates get policy", "host", u.HostID, "err", err)
		return false
	}
	if !l.policyAllows(pol) {
		return false
	}
	if pol.PatchOnly && !PatchOnly(ct.ImageVersion, u.Version) {
		return false
	}
	host, err := l.Store.GetHost(ctx, u.OrgID, u.HostID)
	if err != nil {
		return false
	}
	if host.RevokedAt != nil || host.Info.Mode != "deploy" {
		return false
	}
	if l.Sender == nil || !l.Sender.Connected(u.HostID) {
		return false
	}
	blocked, err := l.Store.UpdateBlocked(ctx, u.OrgID, u.HostID, ct.Stack, ct.ContainerID, u.CandidateDigest)
	if err != nil {
		l.Log.Debug("updates blocked lookup", "host", u.HostID, "err", err)
		return false
	}
	if blocked {
		return false
	}

	// Re-read so a policy switched to manual or paused since the first read
	// does not start a run.
	pol, err = l.Store.GetUpdatePolicy(ctx, u.OrgID, u.HostID, ct.Stack)
	if err != nil {
		l.Log.Debug("updates re-read policy", "host", u.HostID, "err", err)
		return false
	}
	if !l.policyAllows(pol) {
		return false
	}
	if pol.PatchOnly && !PatchOnly(ct.ImageVersion, u.Version) {
		return false
	}

	run, created, err := l.Store.CreateUpdateRun(ctx, store.UpdateRun{
		OrgID: u.OrgID, HostID: u.HostID, ContainerID: ct.ContainerID,
		Project: ct.Stack, ImageRef: u.Image, FromDigest: u.RunningDigest, ToDigest: u.CandidateDigest,
		Trigger: store.UpdateTriggerPolicy,
	})
	if err != nil || !created {
		if err != nil {
			l.Log.Warn("updates create policy run", "host", u.HostID, "err", err)
		}
		return false
	}

	sendCtx, cancel := context.WithTimeout(ctx, sendBound)
	defer cancel()
	// update_service is class user: the agent accepts the command at every
	// autonomy level, including AUTHORIZATION_AUTO. AUTO records that a
	// policy started the run, not a person.
	out := SendRun(sendCtx, l.Sender, SendRequest{
		HostID: u.HostID, Run: run,
		Authorization:      agentv1.Authorization_AUTHORIZATION_AUTO,
		RequireHealthCheck: true,
	})
	switch out.Kind {
	case SendNotDelivered:
		l.finishPolicyRun(ctx, u.OrgID, u.HostID, run.ID, store.UpdateFailed, "host not connected")
		l.auditPolicy(ctx, host, u, ct, run, "failed")
		return true
	case SendTerminal:
		l.finishPolicyRun(ctx, u.OrgID, u.HostID, run.ID, out.Status, out.Detail)
		l.auditPolicy(ctx, host, u, ct, run, out.Result)
		return true
	case SendError:
		l.Log.Warn("updates send policy", "host", u.HostID, "err", out.Err, "run_id", run.ID)
		l.auditPolicy(ctx, host, u, ct, run, "started")
		return true
	default:
		l.auditPolicy(ctx, host, u, ct, run, "started")
		return true
	}
}

func (l *Loop) policyAllows(pol store.UpdatePolicy) bool {
	if pol.Mode != store.UpdatePolicyAuto || pol.Paused {
		return false
	}
	ok, err := InWindow(pol.Window, l.now())
	return err == nil && ok
}

func (l *Loop) finishPolicyRun(ctx context.Context, org, host, id uuid.UUID, status, detail string) {
	uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, _, err := l.Store.ApplyUpdateEvent(uctx, org, host, id, status, detail); err != nil {
		l.Log.Error("updates record policy outcome", "err", err, "run_id", id)
	}
}

func (l *Loop) auditPolicy(ctx context.Context, host store.Host, u store.ImageUpdate, ct store.Container, run store.UpdateRun, result string) {
	if l.Audit == nil {
		return
	}
	if err := audit.Record(ctx, l.Audit, audit.Entry{
		OrgID: u.OrgID, At: l.now(), ActorKind: audit.ActorSystem,
		Trigger: audit.TriggerAuto, ActionKind: audit.ActionUpdateService,
		Target: host.Name + "/" + ct.Stack, Result: result,
		Detail: map[string]any{
			"run_id":       run.ID.String(),
			"host_id":      u.HostID.String(),
			"container_id": ct.ContainerID,
			"stack":        ct.Stack,
			"from_digest":  u.RunningDigest,
			"to_digest":    u.CandidateDigest,
		},
	}); err != nil {
		l.Log.Error("audit: record", "err", err, "run_id", run.ID)
	}
}

// pruneScanned drops ScanImage TTL entries whose candidate digest is no longer
// present on any wait/eligible row, so the map cannot grow without bound.
func (l *Loop) pruneScanned(live map[string]struct{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for dig := range l.scanned {
		if _, ok := live[dig]; !ok {
			delete(l.scanned, dig)
		}
	}
}

// decide runs the policy for a stored row.
func (l *Loop) decide(ctx context.Context, u store.ImageUpdate) Result {
	runningFindingsID := u.RunningDigest
	if rs, ok := l.Store.(interface {
		LatestScanForContainer(context.Context, uuid.UUID, uuid.UUID, string) (store.Scan, error)
	}); ok {
		if sc, err := rs.LatestScanForContainer(ctx, u.OrgID, u.HostID, u.ContainerID); err == nil && sc.Status == store.ScanOK && sc.ImageID != "" {
			runningFindingsID = sc.ImageID
		}
	}
	return Decide(Input{
		RunningDigest:      u.RunningDigest,
		CandidateDigest:    u.CandidateDigest,
		CandidateCreated:   timeOrZero(u.CandidateCreated),
		CandidateFirstSeen: timeOrZero(u.CandidateFirstSeen),
		Status:             "ok",
		Now:                time.Now(),
		OrgID:              u.OrgID.String(),
		RunningImageID:     runningFindingsID,
		Lookup:             l.Lookup,
	})
}

func (l *Loop) maybeScan(ctx context.Context, u store.ImageUpdate) {
	if l.Sender == nil || u.CandidateDigest == "" {
		return
	}
	l.mu.Lock()
	last, ok := l.scanned[u.CandidateDigest]
	if ok && time.Since(last) < l.scanTTL {
		l.mu.Unlock()
		return
	}
	l.scanned[u.CandidateDigest] = time.Now()
	l.mu.Unlock()

	cmd := &agentv1.Command{Kind: &agentv1.Command_ScanImage{ScanImage: &agentv1.ScanImage{
		ScanId: uuid.NewString(),
		Ref:    u.Image,
		Digest: u.CandidateDigest,
	}}}
	if _, err := l.Sender.Send(ctx, u.HostID, cmd); err != nil {
		l.Log.Debug("scan image send", "host", u.HostID, "err", err)
	}
}

func (l *Loop) sendPull(ctx context.Context, u store.ImageUpdate) {
	if l.Sender == nil || u.CandidateDigest == "" {
		return
	}
	if u.PulledDigest == u.CandidateDigest {
		return // already pulled for this candidate
	}
	if u.PullAttemptDigest == u.CandidateDigest && u.PullAttemptedAt != nil &&
		time.Since(*u.PullAttemptedAt) < pullRetry {
		return // failed recently; retry at most every pullRetry
	}
	allowYoung := u.Decision == DecisionEligibleCriticalFix
	cmd := &agentv1.Command{Kind: &agentv1.Command_PullImage{PullImage: &agentv1.PullImage{
		Ref:         u.Image,
		Digest:      u.CandidateDigest,
		AllowYoung:  allowYoung,
		MinAgeHours: 48,
	}}}
	res, err := l.Sender.Send(ctx, u.HostID, cmd)
	ok := err == nil && res.GetError() == ""
	if err != nil {
		l.Log.Debug("pull image send", "host", u.HostID, "err", err)
	}
	if merr := l.Store.MarkImagePull(ctx, u.OrgID, u.HostID, u.ContainerID, u.CandidateDigest, ok); merr != nil {
		l.Log.Debug("mark image pull", "host", u.HostID, "err", merr)
	}
}

func timeOrZero(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

// ApplyCandidate runs Decide and returns the ImageUpdate to store.
// findingsImageID is the SBOM image id used for RunningFindings (typically the
// container's latest ok scan image_id). When empty, RunningDigest is used.
//
// prev is the stored row for the container (nil when none). The candidate's
// first-seen time is kept from prev while the digest is unchanged and is now
// for a new digest, matching store.UpsertImageUpdate.
func ApplyCandidate(orgID, hostID uuid.UUID, c *agentv1.ImageCandidate, lookup FindingsLookup, now time.Time, findingsImageID string, prev *store.ImageUpdate) store.ImageUpdate {
	firstSeen := now
	if prev != nil && prev.CandidateDigest == c.GetCandidateDigest() && prev.CandidateFirstSeen != nil {
		firstSeen = *prev.CandidateFirstSeen
	}
	var created *time.Time
	if c.GetCandidateCreatedUnixMs() > 0 {
		t := time.UnixMilli(c.GetCandidateCreatedUnixMs()).UTC()
		created = &t
	}
	runningFindingsID := findingsImageID
	if runningFindingsID == "" {
		runningFindingsID = c.GetRunningDigest()
	}
	in := Input{
		RunningDigest:      c.GetRunningDigest(),
		CandidateDigest:    c.GetCandidateDigest(),
		CandidateCreated:   timeOrZero(created),
		CandidateFirstSeen: firstSeen,
		Status:             c.GetStatus(),
		Error:              c.GetError(),
		Now:                now,
		OrgID:              orgID.String(),
		RunningImageID:     runningFindingsID,
		Lookup:             lookup,
	}
	dec := Decide(in)
	return store.ImageUpdate{
		OrgID:              orgID,
		HostID:             hostID,
		ContainerID:        c.GetContainerId(),
		Image:              c.GetImage(),
		RunningDigest:      c.GetRunningDigest(),
		CandidateDigest:    c.GetCandidateDigest(),
		CandidateCreated:   created,
		CandidateFirstSeen: &firstSeen,
		Decision:           dec.Decision,
		Reason:             dec.Reason,
	}
}
