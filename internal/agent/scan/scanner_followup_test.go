package scan

import (
	"context"
	"slices"
	"testing"
	"time"

	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
)

func TestForcedWhileRunningKeepsFollowUp(t *testing.T) {
	out := &fakeOut{}
	started := make(chan struct{}, 4)
	release := make(chan struct{})
	run := &fakeRunner{fn: func(LaunchRequest) LaunchResult {
		started <- struct{}{}
		<-release
		return LaunchResult{Status: StatusOK, Doc: &HelperDocument{ToolVersion: "t"}}
	}}
	s := NewScanner(Config{QueueCap: 8}, nil, run, out, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)

	s.mu.Lock()
	s.enqueueLocked(job{scanID: "first", imageID: "img", image: "img", trigger: TriggerStart})
	s.mu.Unlock()
	<-started // first is running
	s.mu.Lock()
	s.enqueueForcedLocked(job{scanID: "forced", imageID: "img", image: "img", trigger: TriggerForced})
	s.mu.Unlock()
	// A non-forced enqueue for the same image must still be deduped against the follow-up.
	s.EnqueueForTest(job{scanID: "dup", imageID: "img", image: "img", trigger: TriggerDaily})
	if s.QueueLen() != 1 {
		t.Fatalf("queue=%d want 1 follow-up", s.QueueLen())
	}
	release <- struct{}{} // finish first; its deferred cleanup must not clear the follow-up mark
	<-started
	release <- struct{}{}
	waitReports(t, out, 2, 2*time.Second)
	ids := []string{out.got[0].ScanId, out.got[1].ScanId}
	if ids[0] != "first" || ids[1] != "forced" {
		t.Fatalf("reports=%v", ids)
	}
}

func TestQueueFullReportsFailedForDropped(t *testing.T) {
	out := &fakeOut{}
	s := NewScanner(Config{QueueCap: 2}, nil, &fakeRunner{}, out, nil)
	for _, id := range []string{"a", "b", "c"} {
		s.EnqueueForTest(job{scanID: "scan-" + id, imageID: id, image: id, trigger: TriggerForced})
	}
	if s.QueueLen() != 2 {
		t.Fatalf("queue=%d", s.QueueLen())
	}
	out.mu.Lock()
	defer out.mu.Unlock()
	if len(out.got) != 1 || out.got[0].ScanId != "scan-a" || out.got[0].Status != StatusFailed || out.got[0].Error != "scan queue full" {
		t.Fatalf("reports=%v", out.got)
	}
}

func TestOnRunningCoalescesLatestWins(t *testing.T) {
	s := NewScanner(Config{}, nil, &fakeRunner{}, &fakeOut{}, nil)
	s.OnRunning(map[string]string{"a": "1"})
	s.OnRunning(map[string]string{"b": "2"})
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.latestRun) != 1 || s.latestRun["b"] != "2" {
		t.Fatalf("latest=%v", s.latestRun)
	}
}

// Candidate scans carry their own request; a newer one for the same digest
// replaces the queued one and says so.
func TestCandidateReplacingQueuedReportsSuperseded(t *testing.T) {
	out := &fakeOut{}
	s := NewScanner(Config{QueueCap: 4}, nil, &fakeRunner{}, out, nil)
	s.mu.Lock()
	s.enqueueForcedLocked(job{scanID: "scan-1", imageID: "a", image: "a", registry: "a@a", trigger: TriggerCandidate})
	s.enqueueForcedLocked(job{scanID: "scan-2", imageID: "a", image: "a", registry: "a@a", trigger: TriggerCandidate})
	s.mu.Unlock()
	if s.QueueLen() != 1 {
		t.Fatalf("queue=%d", s.QueueLen())
	}
	out.mu.Lock()
	defer out.mu.Unlock()
	if len(out.got) != 1 || out.got[0].ScanId != "scan-1" || out.got[0].Status != StatusFailed {
		t.Fatalf("reports=%v", out.got)
	}
}

// covered returns every container a report applies to, sorted, as id=image.
func covered(r *agentv1.SbomReport) []string {
	out := []string{r.GetContainerId() + "=" + r.GetImage()}
	for _, c := range r.GetAlsoContainers() {
		out = append(out, c.GetContainerId()+"="+c.GetImage())
	}
	slices.Sort(out)
	return out
}

func sharedImageScanner(run Runner, out Reporter) *Scanner {
	s := NewScanner(Config{QueueCap: 8, DailyEvery: time.Hour}, nil, run, out, nil)
	s.SetRunningForTest([]containerInfo{
		{ID: "c1", Image: "nginx:alpine", ImageID: "sha256:a"},
		{ID: "c2", Image: "nginx:1", ImageID: "sha256:a"},
		{ID: "c3", Image: "busybox", ImageID: "sha256:b"},
	})
	return s
}

func TestSharedImageIsScannedOnceForAllContainers(t *testing.T) {
	for name, enqueue := range map[string]func(*Scanner){
		TriggerDaily:  (*Scanner).enqueueDaily,
		TriggerDeploy: func(s *Scanner) { s.OnDeployHealthy("p") },
	} {
		t.Run(name, func(t *testing.T) {
			out, run := &fakeOut{}, &fakeRunner{}
			s := sharedImageScanner(run, out)
			enqueue(s)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { s.Run(ctx); close(done) }()
			waitReports(t, out, 2, 2*time.Second)
			cancel()
			<-done
			if len(run.reqs) != 2 || len(out.got) != 2 {
				t.Fatalf("scans=%d reports=%d, want one per image", len(run.reqs), len(out.got))
			}
			for _, r := range out.got {
				want := []string{"c3=busybox"}
				if r.GetImageId() == "sha256:a" {
					want = []string{"c1=nginx:alpine", "c2=nginx:1"}
				}
				if r.GetStatus() != StatusOK || r.GetTrigger() != name || !slices.Equal(covered(r), want) {
					t.Errorf("%s %s %q covers %v, want ok for %v", r.GetTrigger(), r.GetStatus(), r.GetError(), covered(r), want)
				}
			}
		})
	}
}

// A container that starts while its image is being scanned gets that result.
func TestContainerStartedDuringScanIsCovered(t *testing.T) {
	out := &fakeOut{}
	var s *Scanner
	s = sharedImageScanner(&fakeRunner{fn: func(LaunchRequest) LaunchResult {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.running["c4"] = containerInfo{ID: "c4", Image: "nginx", ImageID: "sha256:a"}
		s.enqueueLocked(job{containerID: "c4", image: "nginx", imageID: "sha256:a", trigger: TriggerStart})
		return LaunchResult{Status: StatusOOM, Error: "too big"}
	}}, out)
	running := job{containerID: "c1", image: "nginx:alpine", imageID: "sha256:a", trigger: TriggerStart, gen: 1}
	s.pending[running.key()] = running.gen
	s.execJob(context.Background(), running)
	want := []string{"c1=nginx:alpine", "c2=nginx:1", "c4=nginx"}
	if len(out.got) != 1 || out.got[0].GetStatus() != StatusOOM || !slices.Equal(covered(out.got[0]), want) {
		t.Fatalf("reports=%v, want one oom for %v", out.got, want)
	}
	if s.QueueLen() != 0 {
		t.Fatalf("queue=%d, want no second scan", s.QueueLen())
	}
	s.EnqueueForTest(job{containerID: "c5", image: "nginx", imageID: "sha256:a", trigger: TriggerStart})
	if s.QueueLen() != 1 {
		t.Fatal("a container that starts after the report is not scanned")
	}
}

func TestMergedRequestKeepsStoppedContainerAndTrigger(t *testing.T) {
	out := &fakeOut{}
	s := sharedImageScanner(&fakeRunner{}, out)
	// A person asked for a scan of a stopped container, then the daily run came.
	s.mu.Lock()
	s.enqueueForcedLocked(job{scanID: "asked", containerID: "stopped", image: "nginx:old", imageID: "sha256:a", trigger: TriggerForced})
	s.mu.Unlock()
	s.enqueueDaily()
	s.mu.Lock()
	i := slices.IndexFunc(s.queue, func(j job) bool { return j.imageID == "sha256:a" })
	j := s.queue[i]
	s.mu.Unlock()
	if len(out.got) != 0 {
		t.Fatalf("merged requests reported as failed: %v", out.got)
	}
	s.execJob(context.Background(), j)
	want := []string{"c1=nginx:alpine", "c2=nginx:1", "stopped=nginx:old"}
	if r := out.got[0]; r.GetTrigger() != TriggerForced || !slices.Equal(covered(r), want) {
		t.Fatalf("%s covers %v, want forced for %v", r.GetTrigger(), covered(r), want)
	}
}

// With the containerd image store a local image can have the digest of a
// candidate. The two scans are different work.
func TestCandidateScanDoesNotStandInForContainers(t *testing.T) {
	out := &fakeOut{}
	s := sharedImageScanner(&fakeRunner{}, out)
	cand := job{image: "nginx", imageID: "sha256:a", registry: "nginx@sha256:a", trigger: TriggerCandidate}
	s.mu.Lock()
	s.enqueueForcedLocked(cand)
	s.mu.Unlock()
	s.EnqueueForTest(job{containerID: "c1", image: "nginx:alpine", imageID: "sha256:a", trigger: TriggerStart})
	if s.QueueLen() != 2 {
		t.Fatalf("queue=%d, want both scans", s.QueueLen())
	}
	s.execJob(context.Background(), cand)
	if got := out.got[0].GetAlsoContainers(); len(got) != 0 {
		t.Fatalf("candidate scan covers %v", got)
	}
}
