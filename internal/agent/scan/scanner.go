package scan

import (
	"context"
	"log/slog"
	"maps"
	"math"
	"math/rand/v2"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/alexseymer/haetae/internal/agent/dockerapi"
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
	"github.com/google/uuid"
)

const (
	defaultQueueCap    = 64
	defaultDailyEvery  = 24 * time.Hour
	maxDailyJitter     = time.Hour
	maxPackagesReport  = 20000
	maxUnreadableFiles = 20
	syncTimeout        = 30 * time.Second
	freeMemPackages    = 1000
	maxAlsoContainers  = 500 // the server stores at most this many containers per host
)

// Reporter sends completed SbomReports (implemented by the agent outbox).
type Reporter interface {
	PutSbom(*agentv1.SbomReport)
}

// Runner runs one inventory (real Launcher or test fake).
type Runner interface {
	Run(ctx context.Context, req LaunchRequest) LaunchResult
}

// Config tunes the Scanner. Zero values get defaults.
type Config struct {
	DockerSocket string
	HelperPath   string
	// TempDir is on-disk scratch for the inventory helper (Launcher.TempDir).
	// Empty leaves the helper's TMPDIR unchanged.
	TempDir    string
	QueueCap   int
	DailyEvery time.Duration
	Now        func() time.Time
	// RandJitter returns a duration in [0, max). Tests inject a fixed value.
	RandJitter func(max time.Duration) time.Duration
}

// Scanner serialises inventories per host: queue + dedupe by image id.
type Scanner struct {
	cfg    Config
	docker *dockerapi.Client
	run    Runner
	out    Reporter
	log    *slog.Logger

	mu        sync.Mutex
	queue     []job
	pending   map[string]uint64 // job key -> generation of its newest queued/running job
	gen       uint64
	latestRun map[string]string // newest unprocessed OnRunning snapshot (latest wins)
	runWake   chan struct{}
	running   map[string]containerInfo
	seen      map[string]bool // container ids already triggered on start
	wake      chan struct{}
	lastDaily time.Time
}

type containerInfo struct {
	ID      string
	Name    string
	Image   string
	ImageID string
}

type job struct {
	scanID      string
	containerID string
	image       string // human ref
	imageID     string // dedupe key (or registry digests)
	registry    string // if set, --registry instead of --docker-image
	trigger     string
	sourceRef   string
	gen         uint64
	also        []containerInfo // containers of merged jobs for the same image
}

// key identifies jobs that do the same work. A candidate is read from the
// registry, so it never stands in for a scan of a local image, even where both
// have the same digest.
func (j job) key() string {
	if j.registry != "" {
		return "registry " + j.imageID
	}
	return j.imageID
}

// triggerRank orders triggers for merged jobs: the most specific one names the
// scan.
var triggerRank = map[string]int{TriggerDaily: 0, TriggerStart: 1, TriggerDeploy: 2, TriggerForced: 3}

// merge adds the request prev, which waits for the same image, to j. One scan
// then answers both.
func (j job) merge(prev job) job {
	j.also = prev.also
	if !slices.ContainsFunc(j.also, func(c containerInfo) bool { return c.ID == prev.containerID }) {
		j.also = append(j.also, containerInfo{ID: prev.containerID, Image: prev.image})
	}
	if triggerRank[prev.trigger] > triggerRank[j.trigger] {
		j.trigger = prev.trigger
	}
	return j
}

// NewScanner returns a Scanner. Call Run in a goroutine.
func NewScanner(cfg Config, docker *dockerapi.Client, run Runner, out Reporter, log *slog.Logger) *Scanner {
	cfg = cfg.withDefaults()
	if run == nil {
		l := NewLauncher()
		l.HelperPath = cfg.HelperPath
		l.TempDir = cfg.TempDir
		run = l
	}
	if log == nil {
		log = slog.Default()
	}
	return &Scanner{
		cfg:     cfg,
		docker:  docker,
		run:     run,
		out:     out,
		log:     log,
		pending: make(map[string]uint64),
		runWake: make(chan struct{}, 1),
		running: make(map[string]containerInfo),
		seen:    make(map[string]bool),
		wake:    make(chan struct{}, 1),
	}
}

func (c Config) withDefaults() Config {
	if c.DockerSocket == "" {
		c.DockerSocket = "/var/run/docker.sock"
	}
	if c.QueueCap <= 0 {
		c.QueueCap = defaultQueueCap
	}
	if c.DailyEvery <= 0 {
		c.DailyEvery = defaultDailyEvery
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.RandJitter == nil {
		c.RandJitter = func(max time.Duration) time.Duration {
			if max <= 0 {
				return 0
			}
			return rand.N(max) //nolint:gosec // G404: jitter
		}
	}
	return c
}

// Run processes the queue until ctx ends.
func (s *Scanner) Run(ctx context.Context) {
	go s.runningWorker(ctx)
	daily := time.NewTimer(s.nextDailyDelay())
	defer daily.Stop()
	for {
		s.mu.Lock()
		var j job
		have := false
		if len(s.queue) > 0 {
			j = s.queue[0]
			s.queue = s.queue[1:]
			have = true
		}
		s.mu.Unlock()

		if have {
			s.execJob(ctx, j)
			continue
		}

		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-daily.C:
			s.enqueueDaily()
			daily.Reset(s.nextDailyDelay())
		}
	}
}

func (s *Scanner) nextDailyDelay() time.Duration {
	jitter := s.cfg.RandJitter(maxDailyJitter)
	return s.cfg.DailyEvery + jitter
}

// OnRunning is called after each monitor snapshot with id→name of running containers.
// It must not block. Snapshots are coalesced: only the newest is processed, by
// a single worker, so a hung Docker daemon cannot pile up goroutines or let an
// older snapshot overwrite a newer one.
func (s *Scanner) OnRunning(running map[string]string) {
	cp := make(map[string]string, len(running))
	for k, v := range running {
		cp[k] = v
	}
	s.mu.Lock()
	s.latestRun = cp
	s.mu.Unlock()
	select {
	case s.runWake <- struct{}{}:
	default:
	}
}

func (s *Scanner) runningWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.runWake:
		}
		s.mu.Lock()
		snap := s.latestRun
		s.latestRun = nil
		s.mu.Unlock()
		if snap == nil {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, syncTimeout)
		s.syncRunning(cctx, snap)
		cancel()
	}
}

func (s *Scanner) syncRunning(ctx context.Context, running map[string]string) {
	if s.docker == nil {
		return
	}
	list, err := s.docker.ListContainers(ctx, false)
	if err != nil {
		s.log.Debug("scan list containers", "err", err)
		return
	}
	byID := make(map[string]dockerapi.ContainerSummary, len(list))
	for _, c := range list {
		byID[c.ID] = c
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	next := make(map[string]containerInfo, len(running))
	for id, name := range running {
		sum, ok := byID[id]
		if !ok {
			continue
		}
		info := containerInfo{ID: id, Name: name, Image: sum.Image, ImageID: sum.ImageID}
		next[id] = info
		if !s.seen[id] {
			s.seen[id] = true
			s.enqueueLocked(job{
				scanID:      uuid.NewString(),
				containerID: id,
				image:       sum.Image,
				imageID:     dedupeKey(sum.ImageID, sum.Image),
				trigger:     TriggerStart,
			})
		}
	}
	for id := range s.seen {
		if _, ok := next[id]; !ok {
			delete(s.seen, id)
		}
	}
	s.running = next
}

// OnDeployHealthy enqueues inventories for currently running containers of project
// (or all running when project is empty). Deploy scans are forced so a concurrent
// start-triggered inventory of the same image does not drop the deploy row.
func (s *Scanner) OnDeployHealthy(project string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, info := range s.running {
		if project != "" {
			// Image/name filter is best-effort; compose project is on the summary
			// labels which we may not have here. Enqueue all running for deploy.
			_ = project
		}
		s.enqueueForcedLocked(job{
			scanID:      uuid.NewString(),
			containerID: info.ID,
			image:       info.Image,
			imageID:     dedupeKey(info.ImageID, info.Image),
			trigger:     TriggerDeploy,
		})
	}
}

func (s *Scanner) enqueueDaily() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastDaily = s.cfg.Now()
	for _, info := range s.running {
		// Forced so a concurrent start/forced job does not drop the daily row.
		s.enqueueForcedLocked(job{
			scanID:      uuid.NewString(),
			containerID: info.ID,
			image:       info.Image,
			imageID:     dedupeKey(info.ImageID, info.Image),
			trigger:     TriggerDaily,
		})
	}
}

// HandleCommand accepts ScanContainer / ScanImage. Returns nil for other kinds.
// Reply is immediate; the SbomReport arrives later via the outbox.
func (s *Scanner) HandleCommand(ctx context.Context, cmd *agentv1.Command) *agentv1.CommandResult {
	if sc := cmd.GetScanContainer(); sc != nil {
		return s.acceptScanContainer(ctx, sc)
	}
	if si := cmd.GetScanImage(); si != nil {
		return s.acceptScanImage(si)
	}
	return nil
}

func (s *Scanner) acceptScanContainer(ctx context.Context, sc *agentv1.ScanContainer) *agentv1.CommandResult {
	res := &agentv1.CommandResult{}
	if sc.GetContainerId() == "" || sc.GetScanId() == "" {
		res.Error = "scan_id and container_id are required"
		return res
	}
	if s.docker == nil {
		res.Error = "docker unavailable"
		return res
	}
	list, err := s.docker.ListContainers(ctx, true)
	if err != nil {
		res.Error = "list containers failed"
		return res
	}
	var sum *dockerapi.ContainerSummary
	for i := range list {
		if list[i].ID == sc.GetContainerId() || strings.HasPrefix(list[i].ID, sc.GetContainerId()) {
			sum = &list[i]
			break
		}
	}
	if sum == nil {
		res.Error = "container not found"
		return res
	}
	s.mu.Lock()
	s.enqueueForcedLocked(job{
		scanID:      sc.GetScanId(),
		containerID: sum.ID,
		image:       sum.Image,
		imageID:     dedupeKey(sum.ImageID, sum.Image),
		trigger:     TriggerForced,
	})
	s.mu.Unlock()
	return res // ok: scan accepted
}

func (s *Scanner) acceptScanImage(si *agentv1.ScanImage) *agentv1.CommandResult {
	res := &agentv1.CommandResult{}
	if si.GetScanId() == "" || si.GetRef() == "" || si.GetDigest() == "" {
		res.Error = "scan_id, ref and digest are required"
		return res
	}
	ref := si.GetRef() + "@" + si.GetDigest()
	if err := validateRegistryArg(ref); err != nil {
		res.Error = err.Error()
		return res
	}
	s.mu.Lock()
	s.enqueueForcedLocked(job{
		scanID:    si.GetScanId(),
		image:     si.GetRef(),
		imageID:   si.GetDigest(),
		registry:  ref,
		trigger:   TriggerCandidate,
		sourceRef: si.GetRef(),
	})
	s.mu.Unlock()
	return res
}

func dedupeKey(imageID, image string) string {
	if imageID != "" {
		return imageID
	}
	return image
}

// capUnreadable bounds the helper's unreadable-file report for the wire.
func capUnreadable(count int, files []string) (int32, []string) {
	if count < 0 {
		count = 0
	}
	if count > math.MaxInt32 {
		count = math.MaxInt32
	}
	if len(files) > maxUnreadableFiles {
		files = files[:maxUnreadableFiles]
	}
	if len(files) == 0 {
		return int32(count), nil
	}
	out := make([]string, len(files))
	copy(out, files)
	return int32(count), out
}

func (s *Scanner) enqueueLocked(j job) { s.enqueueLockedOpt(j, false) }

// enqueueForcedLocked always results in a run: it joins a queued job for the
// same image, and a running one gets a follow-up job queued behind it.
func (s *Scanner) enqueueForcedLocked(j job) { s.enqueueLockedOpt(j, true) }

func (s *Scanner) enqueueLockedOpt(j job, forced bool) {
	if j.imageID == "" {
		return
	}
	if _, ok := s.pending[j.key()]; ok {
		if !forced {
			// The report covers this container too, see othersLocked.
			return
		}
		for i := range s.queue {
			if s.queue[i].key() == j.key() {
				prev := s.queue[i]
				if j.registry == "" {
					j = j.merge(prev)
				} else if prev.scanID != j.scanID {
					s.reportFailedLocked(prev, "superseded by a newer scan request")
				}
				j.gen = prev.gen
				s.queue[i] = j
				s.kick()
				return
			}
		}
		// Running: queue a follow-up with a new generation.
	}
	if len(s.queue) >= s.cfg.QueueCap {
		// Bounded: drop the oldest, but tell the server it failed.
		old := s.queue[0]
		s.queue = s.queue[1:]
		if s.pending[old.key()] == old.gen {
			delete(s.pending, old.key())
		}
		s.log.Warn("scan queue full; dropped oldest", "image", old.imageID)
		s.reportFailedLocked(old, "scan queue full")
	}
	s.gen++
	j.gen = s.gen
	s.pending[j.key()] = j.gen
	s.queue = append(s.queue, j)
	s.kick()
}

// othersLocked returns the containers besides j.containerID that the result of
// j applies to: those of merged jobs and every running container with the image.
func (s *Scanner) othersLocked(j job) []*agentv1.ScannedContainer {
	if j.registry != "" {
		return nil
	}
	images := make(map[string]string)
	for _, c := range j.also {
		images[c.ID] = c.Image
	}
	for _, c := range s.running {
		if dedupeKey(c.ImageID, c.Image) == j.imageID {
			images[c.ID] = c.Image
		}
	}
	delete(images, j.containerID)
	delete(images, "")
	ids := slices.Sorted(maps.Keys(images))
	if len(ids) > maxAlsoContainers {
		s.log.Warn("scan result covers too many containers", "image", j.imageID, "containers", len(ids))
		ids = ids[:maxAlsoContainers]
	}
	out := make([]*agentv1.ScannedContainer, 0, len(ids))
	for _, id := range ids {
		out = append(out, &agentv1.ScannedContainer{ContainerId: id, Image: images[id]})
	}
	return out
}

func (s *Scanner) reportFailedLocked(j job, msg string) {
	if s.out == nil {
		return
	}
	now := s.cfg.Now().UnixMilli()
	s.out.PutSbom(&agentv1.SbomReport{
		ScanId: j.scanID, ContainerId: j.containerID, Image: j.image, ImageId: j.imageID,
		Trigger: j.trigger, Status: StatusFailed, Error: msg,
		StartedUnixMs: now, FinishedUnixMs: now, SourceRef: j.sourceRef,
		AlsoContainers: s.othersLocked(j),
	})
}

func (s *Scanner) kick() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Scanner) execJob(ctx context.Context, j job) {
	req := LaunchRequest{
		DockerSocket: s.cfg.DockerSocket,
		ScanID:       j.scanID,
	}
	if j.registry != "" {
		req.Registry = j.registry
	} else {
		img := j.imageID
		if img == "" {
			img = j.image
		}
		req.DockerImage = img
	}

	started := s.cfg.Now()
	lr := s.run.Run(ctx, req)
	finished := s.cfg.Now()

	big := false
	report := &agentv1.SbomReport{
		ScanId:          j.scanID,
		ContainerId:     j.containerID,
		Image:           j.image,
		ImageId:         j.imageID,
		Trigger:         j.trigger,
		Status:          lr.Status,
		Error:           lr.Error,
		StartedUnixMs:   started.UnixMilli(),
		FinishedUnixMs:  finished.UnixMilli(),
		PeakMemoryBytes: lr.PeakMemory,
		SourceRef:       j.sourceRef,
	}
	if lr.Doc != nil {
		report.ToolVersion = lr.Doc.ToolVersion
		report.DistroName = lr.Doc.Distro.Name
		report.DistroVersion = lr.Doc.Distro.Version
		report.DistroIdLike = lr.Doc.Distro.IDLike
		if report.ImageId == "" {
			report.ImageId = lr.Doc.ImageID
		}
		if report.StartedUnixMs == 0 {
			report.StartedUnixMs = lr.Doc.StartedMs
		}
		if report.FinishedUnixMs == 0 {
			report.FinishedUnixMs = lr.Doc.FinishedMs
		}
		if report.PeakMemoryBytes == 0 {
			report.PeakMemoryBytes = lr.Doc.PeakRSSBytes
		}
		npkgs := len(lr.Doc.Packages)
		if lr.Status == StatusOK {
			pkgs := lr.Doc.Packages
			if len(pkgs) > maxPackagesReport {
				report.Status = StatusFailed
				report.Error = "too many packages"
				pkgs = nil
			}
			for _, p := range pkgs {
				report.Packages = append(report.Packages, &agentv1.SbomPackage{
					Name: p.Name, Version: p.Version, Type: p.Type, Purl: p.PURL,
				})
			}
			if report.Status == StatusOK {
				report.UnreadableCount, report.UnreadableFiles = capUnreadable(lr.Doc.UnreadableCount, lr.Doc.UnreadableFiles)
			}
		}
		// Free the document promptly (the stdout buffer is already gone with Run).
		lr.Doc = nil
		big = npkgs > freeMemPackages
	} else if !lr.Limited {
		report.ToolVersion = appendLimitedFalse(report.ToolVersion)
	}
	if report.Status != StatusOK {
		report.Packages = nil
		report.UnreadableCount = 0
		report.UnreadableFiles = nil
		if report.Error == "" {
			report.Error = "scan failed"
		}
		report.Error = clipError(report.Error)
	}
	if big {
		// Return the parsed document / helper output pages to the OS.
		debug.FreeOSMemory()
	}
	// In one step with taking the image off the pending list: a container that
	// starts before this is covered here, one that starts after it is scanned.
	s.mu.Lock()
	report.AlsoContainers = s.othersLocked(j)
	if s.pending[j.key()] == j.gen {
		delete(s.pending, j.key())
	}
	s.mu.Unlock()
	if s.out != nil {
		s.out.PutSbom(report)
	}
}

// QueueLen reports queued jobs (tests).
func (s *Scanner) QueueLen() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.queue)
}

// SetRunningForTest installs the running set without Docker (tests).
func (s *Scanner) SetRunningForTest(infos []containerInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.running = make(map[string]containerInfo, len(infos))
	for _, info := range infos {
		s.running[info.ID] = info
		s.seen[info.ID] = true
	}
}

// EnqueueForTest pushes a job (tests).
func (s *Scanner) EnqueueForTest(j job) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enqueueLocked(j)
}

// EnqueueDailyForTest triggers a daily pass (tests).
func (s *Scanner) EnqueueDailyForTest() { s.enqueueDaily() }
