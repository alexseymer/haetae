package imagecheck

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"os"
	"strings"
	"time"

	"github.com/alexseymer/haetae/internal/agent/dockerapi"
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
)

// Emitter sends ImageCandidates.
type Emitter interface {
	PutImageCandidates(*agentv1.ImageCandidates)
}

// maxLookupsPerRound caps the registry lookups of one Check.
const maxLookupsPerRound = 200

// envImageCheck turns every registry request off when set to "off".
const envImageCheck = "HAETAE_AGENT_IMAGECHECK"

// Checker looks up registry digests for running containers.
type Checker struct {
	Docker   *dockerapi.Client
	Registry *RegistryClient
	Emit     Emitter
	Log      *slog.Logger
	Now      func() time.Time
	Interval time.Duration // default 24h
	Jitter   time.Duration // default 1h
	// FirstDelay is the settle time before the first Check (default 30s).
	FirstDelay time.Duration
	// Disabled makes Run and Check make no registry request.
	Disabled bool
}

// roundState is what one Check shares between its images.
type roundState struct {
	lookups int  // registry lookups started in this round
	limited bool // a 429 ended the round; the rest make no request
}

// New returns a Checker.
func New(docker *dockerapi.Client, emit Emitter, log *slog.Logger) *Checker {
	if log == nil {
		log = slog.Default()
	}
	return &Checker{
		Docker:   docker,
		Registry: &RegistryClient{},
		Emit:     emit,
		Log:      log,
		Now:      time.Now,
		Interval: 24 * time.Hour,
		Jitter:   time.Hour,
		Disabled: os.Getenv(envImageCheck) == "off",
	}
}

// Run emits candidates daily (with jitter) until ctx ends.
func (c *Checker) Run(ctx context.Context) {
	if c.Disabled {
		c.Log.Info("image check disabled")
		return
	}
	first := c.FirstDelay
	if first <= 0 {
		first = 30 * time.Second
	}
	// First run after a short delay so the agent settles.
	if !sleepCtx(ctx, first) {
		return
	}
	c.Check(ctx)
	for {
		wait := c.Interval
		if c.Jitter > 0 {
			wait += rand.N(c.Jitter) //nolint:gosec
		}
		if wait <= 0 {
			wait = 24 * time.Hour
		}
		if !sleepCtx(ctx, wait) {
			return
		}
		c.Check(ctx)
	}
}

// Check looks up every running container image and emits ImageCandidates.
func (c *Checker) Check(ctx context.Context) {
	if c.Disabled || c.Docker == nil {
		return
	}
	list, err := c.Docker.ListContainers(ctx, false)
	if err != nil {
		c.Log.Debug("imagecheck list", "err", err)
		return
	}
	out := &agentv1.ImageCandidates{Candidates: c.round(ctx, list)}
	if c.Emit != nil && len(out.Candidates) > 0 {
		c.Emit.PutImageCandidates(out)
	}
}

// round checks each container's image in order, under maxLookupsPerRound.
func (c *Checker) round(ctx context.Context, list []dockerapi.ContainerSummary) []*agentv1.ImageCandidate {
	var out []*agentv1.ImageCandidate
	st := &roundState{}
	for _, ctr := range list {
		if cand := c.one(ctx, ctr, st); cand != nil {
			out = append(out, cand)
		}
	}
	return out
}

func (c *Checker) one(ctx context.Context, ctr dockerapi.ContainerSummary, st *roundState) *agentv1.ImageCandidate {
	ref := ctr.Image
	cand := &agentv1.ImageCandidate{
		ContainerId: ctr.ID,
		Image:       ref,
	}
	pinnedDigest := ""
	if isDigestPinned(ref) {
		// A container that Haetae updated runs repo@digest and carries the
		// reference of the Compose file in a label; the check follows that
		// reference. Anything else pinned by the user cannot change.
		tagRef := ctr.Labels.HaetaeImageRef
		// The label alone is not trusted: a base image can carry any label.
		// An update also records the digest it pinned; an image cannot name
		// its own digest, so only a pin written by an update matches.
		if tagRef == "" || isDigestPinned(tagRef) || !sameRepoRef(tagRef, ref) ||
			ctr.Labels.HaetaePinnedDigest != digestFromRef(ref) {
			cand.Status = "unknown"
			cand.Error = "digest-pinned reference cannot change"
			cand.RunningDigest = digestFromRef(ref)
			return cand
		}
		pinnedDigest = digestFromRef(ref)
		ref = tagRef
		cand.Image = tagRef
	}
	if isLocalOnly(ref) {
		cand.Status = "unknown"
		cand.Error = "local-only image"
		return cand
	}

	if pinnedDigest != "" {
		cand.RunningDigest = pinnedDigest
	} else if c.Docker != nil {
		img, err := c.Docker.InspectImage(ctx, ref)
		if err == nil {
			cand.RunningDigest = repoDigest(img.RepoDigests, ref)
		}
	}

	if st.limited {
		return unknownCandidate(cand, "registry rate limit")
	}
	if st.lookups >= maxLookupsPerRound {
		return unknownCandidate(cand, "daily lookup limit reached")
	}
	st.lookups++
	info, err := c.Registry.Lookup(ctx, ref)
	switch {
	case errors.Is(err, ErrTagNotFound):
		cand.Status = "tag_gone"
		return cand
	case errors.Is(err, ErrRateLimited):
		st.limited = true
		c.Log.Warn("registry rate limit, the rest of this check is not looked up")
		return unknownCandidate(cand, "registry rate limit")
	case errors.Is(err, ErrUnauthorized):
		return unknownCandidate(cand, "registry needs credentials")
	case err != nil:
		return unknownCandidate(cand, clip("registry unreachable: "+err.Error(), 200))
	}
	cand.CandidateDigest = candidateDigest(info, cand.RunningDigest)
	if !info.CreatedAt.IsZero() {
		cand.CandidateCreatedUnixMs = info.CreatedAt.UnixMilli()
	}
	cand.SourceUrl = info.SourceURL
	cand.Version = info.Version
	cand.Status = "ok"
	return cand
}

func unknownCandidate(cand *agentv1.ImageCandidate, reason string) *agentv1.ImageCandidate {
	cand.Status = "unknown"
	cand.Error = reason
	return cand
}

// sameRepoRef reports whether two references name the same repository,
// ignoring tag and digest.
func sameRepoRef(a, b string) bool {
	strip := func(r string) string {
		if i := strings.Index(r, "@"); i >= 0 {
			r = r[:i]
		}
		if c := strings.LastIndex(r, ":"); c > strings.LastIndex(r, "/") {
			r = r[:c]
		}
		return r
	}
	return strip(a) != "" && canonicalRepo(strip(a)) == canonicalRepo(strip(b))
}

// canonicalRepo maps the Docker Hub spellings of a repository to one form.
func canonicalRepo(r string) string {
	for _, p := range []string{"index.docker.io/", "registry-1.docker.io/", "docker.io/"} {
		r = strings.TrimPrefix(r, p)
	}
	if !strings.Contains(r, "/") {
		r = "library/" + r
	}
	return r
}

func isDigestPinned(ref string) bool {
	return strings.Contains(ref, "@sha256:")
}

func digestFromRef(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		return ref[i+1:]
	}
	return ""
}

func isLocalOnly(ref string) bool {
	// Image id / sha256 hex without a registry name.
	if strings.HasPrefix(ref, "sha256:") {
		return true
	}
	if len(ref) == 64 && !strings.Contains(ref, "/") && !strings.Contains(ref, ":") {
		return true
	}
	return false
}

func repoDigest(digests []string, ref string) string {
	// Prefer digest matching the repository name.
	repo := ref
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		repo = ref[:i]
	}
	for _, d := range digests {
		if strings.HasPrefix(d, repo+"@") {
			if i := strings.Index(d, "@"); i >= 0 {
				return d[i+1:]
			}
		}
	}
	if len(digests) > 0 {
		if i := strings.Index(digests[0], "@"); i >= 0 {
			return digests[0][i+1:]
		}
	}
	return ""
}

// candidateDigest is the digest to compare with the running one. A tag that
// points to a multi-platform index resolves to the platform manifest, but Docker
// records the index digest for an image it pulled by tag. When the running digest
// is the index digest, the platform manifest below it is the same image: report
// the running digest back so an unchanged image is not reported as changed.
//
// Invariant: the candidate is the index digest only when it equals the running
// digest, that is when nothing changes. For a changed image it stays the platform
// manifest digest, which is what a pull by digest and verifyCandidate check.
func candidateDigest(info ManifestInfo, running string) string {
	if info.IndexDigest != "" && running == info.IndexDigest {
		return running
	}
	return info.Digest
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
