package deploy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/alexseymer/haetae/internal/agent/dockerapi"
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
	"github.com/alexseymer/haetae/internal/redact"
)

func digestHex(fill byte) string {
	return "sha256:" + strings.Repeat(string(fill), 64)
}

var (
	runningDigest   = digestHex('a')
	candidateDigest = digestHex('b')
	otherDigest     = digestHex('c')
	anonVolume      = strings.Repeat("ab", 32)
)

type updateEvents struct {
	mu sync.Mutex
	ev []*agentv1.UpdateEvent
}

func (u *updateEvents) add(e *agentv1.UpdateEvent) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.ev = append(u.ev, &agentv1.UpdateEvent{
		RunId: e.GetRunId(), Phase: e.GetPhase(), Detail: e.GetDetail(), AtUnixMs: e.GetAtUnixMs(),
	})
}

func (u *updateEvents) phases() []agentv1.UpdatePhase {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]agentv1.UpdatePhase, len(u.ev))
	for i, e := range u.ev {
		out[i] = e.GetPhase()
	}
	return out
}

func (u *updateEvents) phasesFor(runID string) []agentv1.UpdatePhase {
	u.mu.Lock()
	defer u.mu.Unlock()
	var out []agentv1.UpdatePhase
	for _, e := range u.ev {
		if e.GetRunId() == runID {
			out = append(out, e.GetPhase())
		}
	}
	return out
}

func (u *updateEvents) lastDetail() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.ev) == 0 {
		return ""
	}
	return u.ev[len(u.ev)-1].GetDetail()
}

func (u *updateEvents) contains(sub string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, e := range u.ev {
		if strings.Contains(e.GetDetail(), sub) {
			return true
		}
	}
	return false
}

// stepClock moves one millisecond per call so the health poll exits after
// one compose ps (HealthWindow is 1ms and the second reading is not before
// the deadline).
func stepClock() func() time.Time {
	var n atomic.Int64
	start := time.Unix(1_700_000_000, 0)
	return func() time.Time {
		return start.Add(time.Duration(n.Add(1)) * time.Millisecond)
	}
}

type scriptDocker struct {
	mu         sync.Mutex
	mode       atomic.Int32 // 0 running digest, 1 candidate, 2 back to running
	replicas   bool
	badReplica bool
	digestFor  string // if set, sha256:old reports this digest
	tweak      func(*dockerapi.ContainerDetail)
	failImage  func(string) bool
	labels     dockerapi.Labels
	inspected  []string
}

func (s *scriptDocker) InspectContainer(_ context.Context, id string) (dockerapi.ContainerDetail, error) {
	s.mu.Lock()
	s.inspected = append(s.inspected, id)
	s.mu.Unlock()
	if id != "c1" && id != "c2" {
		return dockerapi.ContainerDetail{ID: id, State: struct {
			Status     string `json:"Status"`
			Running    bool   `json:"Running"`
			OOMKilled  bool   `json:"OOMKilled"`
			ExitCode   int    `json:"ExitCode"`
			StartedAt  string `json:"StartedAt"`
			FinishedAt string `json:"FinishedAt"`
			Health     *struct {
				Status        string `json:"Status"`
				FailingStreak int    `json:"FailingStreak"`
			} `json:"Health"`
		}{Status: "exited"}}, nil
	}
	img := "sha256:old"
	switch s.mode.Load() {
	case 1:
		img = "sha256:new"
		if s.badReplica && id == "c2" {
			img = "sha256:bad"
		}
	case 2:
		img = "sha256:old"
	}
	d := dockerapi.ContainerDetail{ID: id, Name: "/shop-web-1", Image: img}
	d.State.Status = "running"
	d.State.Running = true
	d.State.Health = &struct {
		Status        string `json:"Status"`
		FailingStreak int    `json:"FailingStreak"`
	}{Status: "healthy"}
	d.Config.Image = "nginx:1.27"
	d.Config.Labels = s.labels
	d.HostConfig.NetworkMode = "shop_default"
	d.NetworkSettings.Networks = map[string]dockerapi.EndpointIP{"shop_default": {}}
	if id == "c1" {
		d.Mounts = []dockerapi.MountPoint{{
			Type: "volume", Name: anonVolume, Destination: "/var/lib/anon",
		}}
	}
	if s.tweak != nil {
		s.tweak(&d)
	}
	return d, nil
}

func (s *scriptDocker) InspectImage(_ context.Context, ref string) (dockerapi.ImageDetail, error) {
	if s.failImage != nil && s.failImage(ref) {
		return dockerapi.ImageDetail{}, errors.New("missing image")
	}
	switch ref {
	case "sha256:old":
		dig := runningDigest
		if s.digestFor != "" {
			dig = s.digestFor
		}
		return dockerapi.ImageDetail{ID: ref, RepoDigests: []string{"nginx@" + dig}}, nil
	case "sha256:new":
		return dockerapi.ImageDetail{ID: ref, RepoDigests: []string{"nginx@" + candidateDigest}}, nil
	case "sha256:bad":
		return dockerapi.ImageDetail{ID: ref, RepoDigests: []string{"nginx@" + otherDigest}}, nil
	default:
		if strings.Contains(ref, "@") {
			return dockerapi.ImageDetail{RepoDigests: []string{ref}}, nil
		}
		return dockerapi.ImageDetail{}, errors.New("missing image")
	}
}

func (s *scriptDocker) ListContainers(context.Context, bool) ([]dockerapi.ContainerSummary, error) {
	web := dockerapi.Labels{ComposeProject: "shop", ComposeService: "web"}
	list := []dockerapi.ContainerSummary{
		{ID: "c1", Labels: web},
		{ID: "other", Labels: dockerapi.Labels{ComposeProject: "else", ComposeService: "db"}},
		{ID: "once", Labels: dockerapi.Labels{ComposeProject: "shop", ComposeService: "web", ComposeOneoff: "True"}},
	}
	if s.replicas {
		list = append(list, dockerapi.ContainerSummary{ID: "c2", Labels: web})
	}
	return list, nil
}

func (s *scriptDocker) saw(id string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, got := range s.inspected {
		if got == id {
			n++
		}
	}
	return n
}

type updateFix struct {
	m        *Manager
	runner   *FakeRunner
	ev       *updateEvents
	docker   *scriptDocker
	state    string
	wd       string
	file     string
	wdReal   string
	fileReal string
	snap     string
	over     string
}

func newUpdateFix(t *testing.T, runner Runner) *updateFix {
	t.Helper()
	wd := t.TempDir()
	file := filepath.Join(wd, "compose.yaml")
	if err := os.WriteFile(file, []byte("services:\n  web:\n    image: nginx:1.27\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wdReal, err := filepath.EvalSymlinks(wd)
	if err != nil {
		t.Fatal(err)
	}
	fileReal, err := filepath.EvalSymlinks(file)
	if err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	ev := &updateEvents{}
	doc := &scriptDocker{labels: dockerapi.Labels{
		ComposeProject:     "shop",
		ComposeService:     "web",
		ComposeWorkingDir:  wd,
		ComposeConfigFiles: file,
	}}
	var fr *FakeRunner
	if runner == nil {
		fr = &FakeRunner{}
		runner = fr
	} else if f, ok := runner.(*FakeRunner); ok {
		fr = f
	} else if b, ok := runner.(*blockingRunner); ok {
		fr = b.FakeRunner
	} else if rec, ok := runner.(*recordingRunner); ok {
		fr = rec.FakeRunner
	}
	m := testManager(t, runner, nil, nil, func(c *Config) {
		c.StateDir = state
		c.Inspect = doc
		c.UpdateEmit = ev.add
		c.Now = stepClock()
	})
	return &updateFix{
		m: m, runner: fr, ev: ev, docker: doc, state: state,
		wd: wd, file: file, wdReal: wdReal, fileReal: fileReal,
		snap: filepath.Join(state, "updates", "run1", snapshotName),
		over: filepath.Join(state, "updates", "run1", overrideName),
	}
}

func updateCommand() *agentv1.Command {
	return &agentv1.Command{
		Id: "cmd1",
		Kind: &agentv1.Command_UpdateService{UpdateService: &agentv1.UpdateService{
			RunId:           "run1",
			ContainerId:     "c1",
			ImageRef:        "nginx:1.27",
			RunningDigest:   runningDigest,
			CandidateDigest: candidateDigest,
		}},
	}
}

func composeJSON(privileged, build bool) string {
	extra := ""
	if privileged {
		extra += `,"privileged":true`
	}
	if build {
		extra += `,"build":{"context":"."}`
	}
	return `{"name":"shop","services":{"web":{"image":"nginx:1.27"` + extra + `,"networks":{"default":null}}},"networks":{"default":{"name":"shop_default"}}}`
}

func psOut(names ...string) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, n := range names {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(psHealthyJSON("web", n))
	}
	b.WriteString(`,{"Name":"shop-db-1","Service":"db","State":"running","Health":"unhealthy","Publishers":[]}`)
	b.WriteByte(']')
	return b.String()
}

func matchComposeSub(sub string) func(Cmd) bool {
	return func(c Cmd) bool {
		if c.Name != "docker" || len(c.Args) == 0 || c.Args[0] != "compose" {
			return false
		}
		for _, a := range c.Args {
			if a == sub {
				return true
			}
		}
		return false
	}
}

func matchProjectSub(project, sub string) func(Cmd) bool {
	return func(c Cmd) bool {
		if !matchComposeSub(sub)(c) {
			return false
		}
		for i, a := range c.Args {
			if a == "-p" && i+1 < len(c.Args) && c.Args[i+1] == project {
				return true
			}
		}
		return false
	}
}

func matchPull() func(Cmd) bool {
	return func(c Cmd) bool {
		return c.Name == "docker" && len(c.Args) > 0 && c.Args[0] == "pull"
	}
}

var forbiddenArgs = []string{"tag", "down", "rm", "-v", "--volumes", "prune", "build"}

func assertNoForbidden(t *testing.T, calls []CmdRecord) {
	t.Helper()
	for _, c := range calls {
		for _, a := range c.Args {
			for _, bad := range forbiddenArgs {
				if a == bad {
					t.Fatalf("forbidden arg %q in %s %v", bad, c.Name, c.Args)
				}
			}
		}
	}
}

func assertPhases(t *testing.T, ev *updateEvents, want ...agentv1.UpdatePhase) {
	t.Helper()
	got := ev.phases()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("phases = %v, want %v (last detail %q)", got, want, ev.lastDetail())
	}
}

func TestUpdateHappyPath(t *testing.T) {
	f := newUpdateFix(t, nil)
	var duringUp bool
	f.runner.Add(
		FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeJSON(false, false)}},
		FakeStep{Match: matchPull()},
		FakeStep{Match: matchComposeSub("up"), After: func(Cmd) {
			duringUp = true
			st, err := os.Stat(filepath.Dir(f.snap))
			if err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
				t.Errorf("snapshot dir: mode=%v err=%v", st, err)
			}
			for _, p := range []string{f.snap, f.over} {
				st, err := os.Stat(p)
				if err != nil || st.Mode().Perm() != 0o600 {
					t.Errorf("%s mode=%v err=%v", p, st, err)
				}
			}
			b, err := os.ReadFile(f.over)
			if err != nil || !strings.Contains(string(b), candidateDigest) || !strings.Contains(string(b), "pull_policy: never") || strings.Contains(string(b), "build:") {
				t.Errorf("override = %q err=%v", b, err)
			}
			rel, err := filepath.Rel(f.wdReal, filepath.Dir(f.snap))
			if err != nil || !strings.HasPrefix(rel, "..") {
				t.Errorf("snapshot %s is inside %s (%s)", f.snap, f.wdReal, rel)
			}
			f.docker.mode.Store(1)
		}},
		FakeStep{Match: matchComposeSub("ps"), Stdout: []string{psOut("shop-web-1")}, Repeat: -1},
	)
	res := f.m.HandleUpdate(context.Background(), updateCommand())
	if res.GetError() != "" {
		t.Fatalf("result error %q, detail %q, calls %v", res.GetError(), f.ev.lastDetail(), cmdNames(f.runner.Calls))
	}
	if !duringUp {
		t.Fatal("compose up did not run")
	}
	want := [][]string{
		{"compose", "-p", "shop", "--project-directory", f.wdReal, "-f", f.fileReal, "config", "--format", "json"},
		{"pull", "nginx@" + candidateDigest},
		{"compose", "-p", "shop", "--project-directory", f.wdReal, "-f", f.snap, "-f", f.over, "up", "-d", "--no-deps", "--pull", "never", "--wait", "--wait-timeout", "120", "web"},
		{"compose", "-p", "shop", "-f", f.snap, "ps", "--format", "json"},
	}
	if len(f.runner.Calls) != len(want) {
		t.Fatalf("calls = %v", cmdNames(f.runner.Calls))
	}
	for i := range want {
		if f.runner.Calls[i].Name != "docker" || !reflect.DeepEqual(f.runner.Calls[i].Args, want[i]) {
			t.Fatalf("call %d = %v\nwant %v", i, f.runner.Calls[i].Args, want[i])
		}
	}
	assertNoForbidden(t, f.runner.Calls)
	assertPhases(t, f.ev, upPulling, upStarting, upHealthy)
	if !strings.Contains(f.ev.lastDetail(), "/var/lib/anon") || !strings.Contains(f.ev.lastDetail(), anonVolume) {
		t.Fatalf("healthy detail does not name the anonymous volume: %q", f.ev.lastDetail())
	}
	if _, err := os.Stat(filepath.Dir(f.snap)); !os.IsNotExist(err) {
		t.Fatalf("snapshot still present: %v", err)
	}
	if _, err := os.Stat(f.file); err != nil {
		t.Fatalf("project file removed: %v", err)
	}
}

func TestUpdateRollback(t *testing.T) {
	f := newUpdateFix(t, nil)
	var overs []string
	record := func(Cmd) {
		b, _ := os.ReadFile(f.over)
		overs = append(overs, string(b))
	}
	f.runner.Add(
		FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeJSON(false, false)}},
		FakeStep{Match: matchPull()},
		FakeStep{Match: matchComposeSub("up"), Err: errors.New("up failed"), After: record},
		FakeStep{Match: matchComposeSub("up"), After: record},
		FakeStep{Match: matchComposeSub("ps"), Stdout: []string{psOut("shop-web-1")}, Repeat: -1},
	)
	res := f.m.HandleUpdate(context.Background(), updateCommand())
	if res.GetError() == "" {
		t.Fatal("expected an error after rollback")
	}
	assertPhases(t, f.ev, upPulling, upStarting, upRolling, upRolled)
	assertNoForbidden(t, f.runner.Calls)
	if len(overs) != 2 || !strings.Contains(overs[0], candidateDigest) || !strings.Contains(overs[1], runningDigest) {
		t.Fatalf("overrides = %q", overs)
	}
	if !strings.Contains(f.ev.lastDetail(), "/var/lib/anon") {
		t.Fatalf("rolled back detail = %q", f.ev.lastDetail())
	}
	// The rollback up is the fourth docker call and names the previous digest only in the override.
	if len(f.runner.Calls) < 4 || !reflect.DeepEqual(f.runner.Calls[3].Args, []string{
		"compose", "-p", "shop", "--project-directory", f.wdReal, "-f", f.snap, "-f", f.over,
		"up", "-d", "--no-deps", "--pull", "never", "--wait", "--wait-timeout", "120", "web",
	}) {
		t.Fatalf("rollback up = %v", cmdNames(f.runner.Calls))
	}
}

func TestUpdateRollbackFailed(t *testing.T) {
	f := newUpdateFix(t, nil)
	f.runner.Add(
		FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeJSON(false, false)}},
		FakeStep{Match: matchPull()},
		FakeStep{Match: matchComposeSub("up"), Err: errors.New("up failed")},
		FakeStep{Match: matchComposeSub("up"), Err: errors.New("rollback up failed")},
	)
	_ = f.m.HandleUpdate(context.Background(), updateCommand())
	assertPhases(t, f.ev, upPulling, upStarting, upRolling, upRollbackFailed)
	detail := f.ev.lastDetail()
	if !strings.Contains(detail, "up failed") || !strings.Contains(detail, "rollback up failed") {
		t.Fatalf("detail = %q", detail)
	}
	assertNoForbidden(t, f.runner.Calls)
}

func TestUpdateReplicas(t *testing.T) {
	f := newUpdateFix(t, nil)
	f.docker.replicas = true
	f.runner.Add(
		FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeJSON(false, false)}},
		FakeStep{Match: matchPull()},
		FakeStep{Match: matchComposeSub("up"), After: func(Cmd) { f.docker.mode.Store(1) }},
		FakeStep{Match: matchComposeSub("ps"), Stdout: []string{psOut("shop-web-1", "shop-web-2")}, Repeat: -1},
	)
	res := f.m.HandleUpdate(context.Background(), updateCommand())
	if res.GetError() != "" {
		t.Fatalf("result %q detail %q", res.GetError(), f.ev.lastDetail())
	}
	assertPhases(t, f.ev, upPulling, upStarting, upHealthy)
	if f.docker.saw("c1") < 2 || f.docker.saw("c2") < 1 {
		t.Fatalf("inspected c1=%d c2=%d, want both replicas", f.docker.saw("c1"), f.docker.saw("c2"))
	}
	if f.docker.saw("other") != 0 || f.docker.saw("once") != 0 {
		t.Fatalf("inspected unrelated containers: %+v", f.docker.inspected)
	}
	assertNoForbidden(t, f.runner.Calls)
}

func TestUpdateBadReplicaRollsBack(t *testing.T) {
	f := newUpdateFix(t, nil)
	f.docker.replicas = true
	f.docker.badReplica = true
	f.runner.Add(
		FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeJSON(false, false)}},
		FakeStep{Match: matchPull()},
		FakeStep{Match: matchComposeSub("up"), After: func(Cmd) { f.docker.mode.Store(1) }},
		FakeStep{Match: matchComposeSub("ps"), Stdout: []string{psOut("shop-web-1", "shop-web-2")}, Repeat: -1},
		FakeStep{Match: matchComposeSub("up"), After: func(Cmd) { f.docker.mode.Store(2) }},
	)
	_ = f.m.HandleUpdate(context.Background(), updateCommand())
	assertPhases(t, f.ev, upPulling, upStarting, upRolling, upRolled)
	if f.docker.saw("c2") < 1 {
		t.Fatal("second replica was not inspected")
	}
	assertNoForbidden(t, f.runner.Calls)
}

func TestUpdateRefusedBeforeChange(t *testing.T) {
	t.Run("drift", func(t *testing.T) {
		f := newUpdateFix(t, nil)
		f.runner.Add(FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeJSON(true, false)}})
		_ = f.m.HandleUpdate(context.Background(), updateCommand())
		assertPhases(t, f.ev, upRefused)
		if !strings.Contains(f.ev.lastDetail(), "compose file drifted") {
			t.Fatalf("detail = %q", f.ev.lastDetail())
		}
		assertReadOnly(t, f.runner.Calls)
	})
	t.Run("build", func(t *testing.T) {
		f := newUpdateFix(t, nil)
		f.runner.Add(FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeJSON(false, true)}})
		_ = f.m.HandleUpdate(context.Background(), updateCommand())
		assertPhases(t, f.ev, upRefused)
		if !strings.Contains(f.ev.lastDetail(), "build") {
			t.Fatalf("detail = %q", f.ev.lastDetail())
		}
		assertReadOnly(t, f.runner.Calls)
	})
	t.Run("traversal", func(t *testing.T) {
		f := newUpdateFix(t, nil)
		f.docker.labels.ComposeConfigFiles = f.wd + "/../passwd"
		_ = f.m.HandleUpdate(context.Background(), updateCommand())
		assertPhases(t, f.ev, upRefused)
		if len(f.runner.Calls) != 0 {
			t.Fatalf("docker calls before refuse: %v", cmdNames(f.runner.Calls))
		}
	})
	t.Run("symlink", func(t *testing.T) {
		f := newUpdateFix(t, nil)
		link := filepath.Join(f.wd, "link.yaml")
		if err := os.Symlink(f.file, link); err != nil {
			t.Fatal(err)
		}
		f.docker.labels.ComposeConfigFiles = link
		_ = f.m.HandleUpdate(context.Background(), updateCommand())
		assertPhases(t, f.ev, upRefused)
		if !strings.Contains(f.ev.lastDetail(), "symlink") {
			t.Fatalf("detail = %q", f.ev.lastDetail())
		}
		if len(f.runner.Calls) != 0 {
			t.Fatalf("docker calls before refuse: %v", cmdNames(f.runner.Calls))
		}
	})
	t.Run("missing labels", func(t *testing.T) {
		f := newUpdateFix(t, nil)
		f.docker.labels.ComposeProject = ""
		_ = f.m.HandleUpdate(context.Background(), updateCommand())
		assertPhases(t, f.ev, upRefused)
		if !strings.Contains(f.ev.lastDetail(), "not a Compose container") {
			t.Fatalf("detail = %q", f.ev.lastDetail())
		}
		if len(f.runner.Calls) != 0 {
			t.Fatalf("calls = %v", cmdNames(f.runner.Calls))
		}
	})
	t.Run("already up to date", func(t *testing.T) {
		f := newUpdateFix(t, nil)
		f.docker.digestFor = candidateDigest
		_ = f.m.HandleUpdate(context.Background(), updateCommand())
		assertPhases(t, f.ev, upRefused)
		if !strings.Contains(f.ev.lastDetail(), "already up to date") {
			t.Fatalf("detail = %q", f.ev.lastDetail())
		}
		if len(f.runner.Calls) != 0 {
			t.Fatalf("calls = %v", cmdNames(f.runner.Calls))
		}
	})
	t.Run("wrong digest", func(t *testing.T) {
		f := newUpdateFix(t, nil)
		f.docker.digestFor = otherDigest
		_ = f.m.HandleUpdate(context.Background(), updateCommand())
		assertPhases(t, f.ev, upRefused)
		if !strings.Contains(f.ev.lastDetail(), "not the expected digest") {
			t.Fatalf("detail = %q", f.ev.lastDetail())
		}
		if len(f.runner.Calls) != 0 {
			t.Fatalf("calls = %v", cmdNames(f.runner.Calls))
		}
	})
}

func assertReadOnly(t *testing.T, calls []CmdRecord) {
	t.Helper()
	if len(calls) == 0 {
		t.Fatal("expected compose config")
	}
	for _, c := range calls {
		for _, a := range c.Args {
			if a == "pull" || a == "up" || a == "tag" || a == "down" || a == "rm" || a == "-v" || a == "--volumes" || a == "prune" || a == "build" {
				t.Fatalf("changing call before refuse: %s %v", c.Name, c.Args)
			}
		}
	}
	assertNoForbidden(t, calls)
}

func TestProjectLockRefusesParallelDeployAndRestart(t *testing.T) {
	block := make(chan struct{})
	br := &blockingRunner{FakeRunner: &FakeRunner{}, block: block, entered: make(chan struct{})}
	br.Add(FakeStep{Match: matchComposeSub("config"), Err: errors.New("stopped")})
	f := newUpdateFix(t, br)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = f.m.HandleUpdate(context.Background(), updateCommand())
	}()
	select {
	case <-br.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("update did not reach docker")
	}
	err := f.m.Handle(context.Background(), inlineDeploy("d2", "shop", "services:\n  web:\n    image: nginx\n"))
	if err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("parallel deploy err = %v", err)
	}
	if _, err := f.m.AcquireProject("shop"); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("restart lock err = %v", err)
	}
	rel, err := f.m.AcquireProject("other")
	if err != nil {
		t.Fatalf("other project: %v", err)
	}
	rel()
	close(block)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("update did not finish")
	}
}

type recordedCmd struct {
	ctx  context.Context
	name string
	args []string
}

type recordingRunner struct {
	*FakeRunner
	mu   sync.Mutex
	seen []recordedCmd
}

func (r *recordingRunner) Run(ctx context.Context, c Cmd) error {
	r.mu.Lock()
	r.seen = append(r.seen, recordedCmd{ctx: ctx, name: c.Name, args: append([]string(nil), c.Args...)})
	r.mu.Unlock()
	return r.FakeRunner.Run(ctx, c)
}

func (r *recordingRunner) ups() []recordedCmd {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []recordedCmd
	for _, s := range r.seen {
		for _, a := range s.args {
			if a == "up" {
				out = append(out, s)
				break
			}
		}
	}
	return out
}

func secretRedact(_ context.Context, lines []string) ([]string, error) {
	rd := redact.New()
	out := make([]string, len(lines))
	for i, line := range lines {
		s, err := rd.Redact(line)
		if err != nil {
			return nil, err
		}
		out[i] = s
	}
	return out, nil
}

func composeDoc(serviceExtra, topExtra string) string {
	return `{"name":"shop","services":{"web":{"image":"nginx:1.27","networks":{"default":null}` +
		serviceExtra + `}},"networks":{"default":{"name":"shop_default"}}` + topExtra + `}`
}

func scriptSuccess(f *updateFix, config string) {
	f.runner.Add(
		FakeStep{Match: matchComposeSub("config"), Stdout: []string{config}},
		FakeStep{Match: matchPull()},
		FakeStep{Match: matchComposeSub("up"), After: func(Cmd) { f.docker.mode.Store(1) }},
		FakeStep{Match: matchComposeSub("ps"), Stdout: []string{psOut("shop-web-1")}, Repeat: -1},
	)
}

func matchingDrift() (map[string]any, map[string]any, dockerapi.ContainerDetail) {
	doc := map[string]any{
		"networks": map[string]any{
			"default": map[string]any{"name": "shop_default"},
		},
	}
	svc := map[string]any{
		"image":    "nginx:1.27",
		"networks": map[string]any{"default": nil},
	}
	var c dockerapi.ContainerDetail
	c.HostConfig.NetworkMode = "shop_default"
	c.NetworkSettings.Networks = map[string]dockerapi.EndpointIP{"shop_default": {}}
	return doc, svc, c
}

func assertDrift(t *testing.T, doc, svc map[string]any, c dockerapi.ContainerDetail, want string) {
	t.Helper()
	if got := driftReason(doc, svc, "shop", c); got != want {
		t.Fatalf("drift = %q, want %q", got, want)
	}
}

func TestUpdateDetailRedactsAcrossClip(t *testing.T) {
	f := newUpdateFix(t, nil)
	f.m.cfg.Redact = secretRedact
	const secret = "password=ZZ-unique-secret-tail"
	const visible = "password=ZZ"
	lead := "start failed: "
	secretStart := maxDetailBytes - len(visible)
	if secretStart <= len(lead) {
		t.Fatal("layout")
	}
	errText := strings.Repeat(".", secretStart-len(lead)) + secret
	raw := lead + errText
	if raw[secretStart:maxDetailBytes] != visible {
		t.Fatalf("secret does not straddle byte %d: %q", maxDetailBytes, raw[secretStart:maxDetailBytes])
	}
	if !strings.HasPrefix(raw[maxDetailBytes:], "-unique-secret-tail") {
		t.Fatalf("tail = %q", raw[maxDetailBytes:])
	}
	f.runner.Add(
		FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeJSON(false, false)}},
		FakeStep{Match: matchPull()},
		FakeStep{Match: matchComposeSub("up"), Err: errors.New(errText)},
		FakeStep{Match: matchComposeSub("up"), Err: errors.New("rollback up failed")},
	)
	_ = f.m.HandleUpdate(context.Background(), updateCommand())
	assertPhases(t, f.ev, upPulling, upStarting, upRolling, upRollbackFailed)
	if f.ev.contains(visible) || f.ev.contains("unique-secret-tail") {
		t.Fatalf("secret leaked: %q", f.ev.lastDetail())
	}
	if !f.ev.contains("start failed") {
		t.Fatalf("detail = %q", f.ev.lastDetail())
	}
}

func TestUpdateDetailClipsOnRuneBoundary(t *testing.T) {
	f := newUpdateFix(t, nil)
	got := f.m.updateDetail(strings.Repeat("a", 499) + "ä" + "zzz")
	if !utf8.ValidString(got) || strings.Contains(got, "ä") || len(got) > maxDetailBytes {
		t.Fatalf("got %q", got)
	}
}

func TestClipBytesRuneBoundary(t *testing.T) {
	got := clipBytes(strings.Repeat("a", 499)+"ä", 500)
	if !utf8.ValidString(got) || strings.Contains(got, "ä") || len(got) != 499 {
		t.Fatalf("got %q len %d", got, len(got))
	}
}

func TestUpdateRollbackFailedKeepsVolumeNotice(t *testing.T) {
	f := newUpdateFix(t, nil)
	f.runner.Add(
		FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeJSON(false, false)}},
		FakeStep{Match: matchPull()},
		FakeStep{Match: matchComposeSub("up"), Err: errors.New(strings.Repeat("E", 2000))},
		FakeStep{Match: matchComposeSub("up"), Err: errors.New("rollback up failed")},
	)
	_ = f.m.HandleUpdate(context.Background(), updateCommand())
	assertPhases(t, f.ev, upPulling, upStarting, upRolling, upRollbackFailed)
	detail := f.ev.lastDetail()
	if len(detail) > maxDetailBytes {
		t.Fatalf("detail length %d", len(detail))
	}
	if !strings.Contains(detail, "anonymous volumes not carried over") || !strings.Contains(detail, "/var/lib/anon") || !strings.HasSuffix(detail, anonVolume+")") {
		t.Fatalf("detail = %q", detail)
	}
}

func TestImageRepoRegistryPort(t *testing.T) {
	dig := "sha256:" + strings.Repeat("a", 64)
	okCases := []struct{ in, want string }{
		{"localhost:5000/app", "localhost:5000/app"},
		{"localhost:5000/app:1.2", "localhost:5000/app"},
		{"localhost:5000/app@" + dig, "localhost:5000/app"},
		{"localhost:5000/app:1.2@" + dig, "localhost:5000/app"},
		{"registry.example.com:443/team/app", "registry.example.com:443/team/app"},
		{"registry.example.com:443/team/app:1.2", "registry.example.com:443/team/app"},
		{"registry.example.com:443/team/app:1.2@" + dig, "registry.example.com:443/team/app"},
		{"nginx:1.27", "nginx"},
		{"nginx@" + dig, "nginx"},
	}
	for _, tc := range okCases {
		got, ok := imageRepo(tc.in)
		if !ok || got != tc.want {
			t.Errorf("imageRepo(%q) = %q, %v; want %q", tc.in, got, ok, tc.want)
		}
	}
	rejected := []string{
		"",
		"localhost:abc/app",
		"localhost:/app",
		":5000/app",
		"localhost:5000:80/app",
		"localhost:5000//app",
		"localhost:5000/../app",
		"localhost:5000/foo/../../app",
		"localhost:5000/-app",
		"-localhost:5000/app",
		"localhost:5000/team:bad/app",
		"local host:5000/app",
		"localhost:5000/app;rm",
		"localhost:5000/app$(id)",
		"localhost:5000/app|sh",
	}
	for _, in := range rejected {
		if got, ok := imageRepo(in); ok {
			t.Errorf("imageRepo(%q) = %q, want reject", in, got)
		}
	}
	if !sameRepo("localhost:5000/app:1.2", "localhost:5000/app@"+dig) {
		t.Fatal("sameRepo port tag vs digest")
	}
	if !sameRepo("registry.example.com:443/team/app:1.2", "registry.example.com:443/team/app") {
		t.Fatal("sameRepo registry port")
	}
	if !sameRepo("docker.io/library/nginx:1.2", "nginx@"+dig) {
		t.Fatal("sameRepo canonical library name")
	}
	if sameRepo("localhost:5000/app", "localhost:5001/app") {
		t.Fatal("different ports compared equal")
	}
	if sameRepo("localhost:abc/app", "localhost:abc/app") {
		t.Fatal("invalid ref compared equal")
	}
	if canonicalRepo(mustRepo(t, "localhost:5000/app:1.2")) != "localhost:5000/app" {
		t.Fatal("canonicalRepo changed a port registry")
	}
}

func mustRepo(t *testing.T, ref string) string {
	t.Helper()
	got, ok := imageRepo(ref)
	if !ok {
		t.Fatalf("imageRepo(%q) rejected", ref)
	}
	return got
}

func TestDriftNetworkClass(t *testing.T) {
	t.Run("none versus default", func(t *testing.T) {
		doc, svc, c := matchingDrift()
		svc["network_mode"] = "none"
		c.HostConfig.NetworkMode = "default"
		assertDrift(t, doc, svc, c, "network_mode")
	})
	t.Run("host versus bridge", func(t *testing.T) {
		doc, svc, c := matchingDrift()
		svc["network_mode"] = "host"
		c.HostConfig.NetworkMode = "bridge"
		assertDrift(t, doc, svc, c, "network_mode")
	})
	t.Run("service and container", func(t *testing.T) {
		doc, svc, c := matchingDrift()
		svc["network_mode"] = "service:db"
		c.HostConfig.NetworkMode = "container:abc123"
		c.NetworkSettings.Networks = map[string]dockerapi.EndpointIP{"other": {}}
		assertDrift(t, doc, svc, c, "network_mode")
	})
	t.Run("service:db", func(t *testing.T) {
		doc, svc, c := matchingDrift()
		svc["network_mode"] = "service:db"
		c.HostConfig.NetworkMode = "service:db"
		assertDrift(t, doc, svc, c, "network_mode")
	})
	t.Run("container id", func(t *testing.T) {
		doc, svc, c := matchingDrift()
		svc["network_mode"] = "container:abc123"
		c.HostConfig.NetworkMode = "container:abc123"
		assertDrift(t, doc, svc, c, "network_mode")
	})
	t.Run("bridge and user network", func(t *testing.T) {
		doc, svc, c := matchingDrift()
		svc["network_mode"] = "bridge"
		assertDrift(t, doc, svc, c, "")
	})
	t.Run("host unchanged", func(t *testing.T) {
		doc, svc, c := matchingDrift()
		svc["network_mode"] = "host"
		c.HostConfig.NetworkMode = "host"
		c.NetworkSettings.Networks = map[string]dockerapi.EndpointIP{"other": {}}
		assertDrift(t, doc, svc, c, "")
	})
}

func TestUpdateNetworkClassRefused(t *testing.T) {
	t.Run("none versus default", func(t *testing.T) {
		f := newUpdateFix(t, nil)
		f.docker.tweak = func(d *dockerapi.ContainerDetail) {
			d.HostConfig.NetworkMode = "default"
		}
		f.runner.Add(FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeDoc(`,"network_mode":"none"`, "")}})
		_ = f.m.HandleUpdate(context.Background(), updateCommand())
		assertPhases(t, f.ev, upRefused)
		if !strings.Contains(f.ev.lastDetail(), "compose file drifted") {
			t.Fatalf("detail = %q", f.ev.lastDetail())
		}
		assertReadOnly(t, f.runner.Calls)
	})
	t.Run("service:db", func(t *testing.T) {
		f := newUpdateFix(t, nil)
		f.docker.tweak = func(d *dockerapi.ContainerDetail) {
			d.HostConfig.NetworkMode = "service:db"
		}
		f.runner.Add(FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeDoc(`,"network_mode":"service:db"`, "")}})
		_ = f.m.HandleUpdate(context.Background(), updateCommand())
		assertPhases(t, f.ev, upRefused)
		if !strings.Contains(f.ev.lastDetail(), "compose file drifted") {
			t.Fatalf("detail = %q", f.ev.lastDetail())
		}
		assertReadOnly(t, f.runner.Calls)
	})
	t.Run("container id", func(t *testing.T) {
		f := newUpdateFix(t, nil)
		f.docker.tweak = func(d *dockerapi.ContainerDetail) {
			d.HostConfig.NetworkMode = "container:abc123"
		}
		f.runner.Add(FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeDoc(`,"network_mode":"container:abc123"`, "")}})
		_ = f.m.HandleUpdate(context.Background(), updateCommand())
		assertPhases(t, f.ev, upRefused)
		if !strings.Contains(f.ev.lastDetail(), "compose file drifted") {
			t.Fatalf("detail = %q", f.ev.lastDetail())
		}
		assertReadOnly(t, f.runner.Calls)
	})
}

func TestUpdateHostNetworkUnchanged(t *testing.T) {
	f := newUpdateFix(t, nil)
	f.docker.tweak = func(d *dockerapi.ContainerDetail) {
		d.HostConfig.NetworkMode = "host"
	}
	scriptSuccess(f, composeDoc(`,"network_mode":"host"`, ""))
	if res := f.m.HandleUpdate(context.Background(), updateCommand()); res.GetError() != "" {
		t.Fatalf("result %q detail %q", res.GetError(), f.ev.lastDetail())
	}
	assertPhases(t, f.ev, upPulling, upStarting, upHealthy)
}

func TestUpdateFileSecretDrift(t *testing.T) {
	const file = "/secrets/db"
	t.Run("matches", func(t *testing.T) {
		f := newUpdateFix(t, nil)
		f.docker.tweak = func(d *dockerapi.ContainerDetail) {
			d.Mounts = append(d.Mounts, dockerapi.MountPoint{Type: "bind", Source: file, Destination: "/run/secrets/db"})
		}
		scriptSuccess(f, composeDoc(`,"secrets":[{"source":"db"}]`, `,"secrets":{"db":{"file":"`+file+`"}}`))
		if res := f.m.HandleUpdate(context.Background(), updateCommand()); res.GetError() != "" {
			t.Fatalf("result %q detail %q", res.GetError(), f.ev.lastDetail())
		}
		assertPhases(t, f.ev, upPulling, upStarting, upHealthy)
	})
	t.Run("added", func(t *testing.T) {
		f := newUpdateFix(t, nil)
		f.runner.Add(FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeDoc(`,"secrets":[{"source":"db","target":"db"}]`, `,"secrets":{"db":{"file":"`+file+`"}}`)}})
		_ = f.m.HandleUpdate(context.Background(), updateCommand())
		assertPhases(t, f.ev, upRefused)
		if !strings.Contains(f.ev.lastDetail(), "compose file drifted") {
			t.Fatalf("detail = %q", f.ev.lastDetail())
		}
		assertReadOnly(t, f.runner.Calls)
	})
	t.Run("external", func(t *testing.T) {
		f := newUpdateFix(t, nil)
		f.runner.Add(FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeDoc(`,"secrets":[{"source":"db"}]`, `,"secrets":{"db":{"external":true}}`)}})
		_ = f.m.HandleUpdate(context.Background(), updateCommand())
		assertPhases(t, f.ev, upRefused)
		assertReadOnly(t, f.runner.Calls)
	})
	t.Run("relative", func(t *testing.T) {
		f := newUpdateFix(t, nil)
		f.runner.Add(FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeDoc(`,"secrets":[{"source":"db"}]`, `,"secrets":{"db":{"file":"db.txt"}}`)}})
		_ = f.m.HandleUpdate(context.Background(), updateCommand())
		assertPhases(t, f.ev, upRefused)
		if !strings.Contains(f.ev.lastDetail(), "compose file drifted") {
			t.Fatalf("detail = %q", f.ev.lastDetail())
		}
		assertReadOnly(t, f.runner.Calls)
	})
}

func TestDriftFileMounts(t *testing.T) {
	t.Run("long target", func(t *testing.T) {
		doc, svc, c := matchingDrift()
		doc["secrets"] = map[string]any{"db": map[string]any{"file": "/secrets/db"}}
		svc["secrets"] = []any{map[string]any{"source": "db", "target": "custom"}}
		c.Mounts = []dockerapi.MountPoint{{Type: "bind", Source: "/secrets/db", Destination: "/run/secrets/custom"}}
		assertDrift(t, doc, svc, c, "")
	})
	t.Run("config file", func(t *testing.T) {
		doc, svc, c := matchingDrift()
		doc["configs"] = map[string]any{"app": map[string]any{"file": "/cfg/app.yaml"}}
		svc["configs"] = []any{map[string]any{"source": "app", "target": "app.yaml"}}
		c.Mounts = []dockerapi.MountPoint{{Type: "bind", Source: "/cfg/app.yaml", Destination: "/app.yaml"}}
		assertDrift(t, doc, svc, c, "")
	})
	t.Run("environment", func(t *testing.T) {
		doc, svc, c := matchingDrift()
		doc["secrets"] = map[string]any{"db": map[string]any{"environment": "DB_PASSWORD"}}
		svc["secrets"] = []any{map[string]any{"source": "db"}}
		assertDrift(t, doc, svc, c, "secrets")
	})
	t.Run("content", func(t *testing.T) {
		doc, svc, c := matchingDrift()
		doc["configs"] = map[string]any{"app": map[string]any{"content": "hello"}}
		svc["configs"] = []any{map[string]any{"source": "app"}}
		assertDrift(t, doc, svc, c, "configs")
	})
	t.Run("added reason", func(t *testing.T) {
		doc, svc, c := matchingDrift()
		doc["secrets"] = map[string]any{"db": map[string]any{"file": "/secrets/db"}}
		svc["secrets"] = []any{map[string]any{"source": "db"}}
		assertDrift(t, doc, svc, c, "bind mounts")
	})
	t.Run("relative file", func(t *testing.T) {
		doc, svc, c := matchingDrift()
		doc["secrets"] = map[string]any{"db": map[string]any{"file": "db.txt"}}
		svc["secrets"] = []any{map[string]any{"source": "db"}}
		assertDrift(t, doc, svc, c, "secrets")
	})
}

func TestDriftTrailingSlashTarget(t *testing.T) {
	doc, svc, c := matchingDrift()
	svc["volumes"] = []any{"/var//lib/data:/data/"}
	c.Mounts = []dockerapi.MountPoint{{Type: "bind", Source: "/var/lib/data", Destination: "/data"}}
	assertDrift(t, doc, svc, c, "")
}

func TestUpdateTrailingSlashTarget(t *testing.T) {
	f := newUpdateFix(t, nil)
	f.docker.tweak = func(d *dockerapi.ContainerDetail) {
		d.Mounts = append(d.Mounts, dockerapi.MountPoint{Type: "bind", Source: "/var/lib/data", Destination: "/data"})
	}
	scriptSuccess(f, composeDoc(`,"volumes":["/var//lib/data:/data/"]`, ""))
	if res := f.m.HandleUpdate(context.Background(), updateCommand()); res.GetError() != "" {
		t.Fatalf("result %q detail %q", res.GetError(), f.ev.lastDetail())
	}
	assertPhases(t, f.ev, upPulling, upStarting, upHealthy)
}

func TestUpdateRollbackAfterCancel(t *testing.T) {
	rec := &recordingRunner{FakeRunner: &FakeRunner{}}
	f := newUpdateFix(t, rec)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{})
	releaseRB := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseRB) }) }
	t.Cleanup(release)
	var rbAlive bool
	f.runner.Add(
		FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeJSON(false, false)}},
		FakeStep{Match: matchPull()},
		FakeStep{Match: matchComposeSub("up"), After: func(Cmd) { cancel() }},
		FakeStep{Match: matchComposeSub("up"), After: func(Cmd) {
			rec.mu.Lock()
			c := rec.seen[len(rec.seen)-1].ctx
			rec.mu.Unlock()
			rbAlive = c.Err() == nil
			close(entered)
			<-releaseRB
		}},
		FakeStep{Match: matchComposeSub("ps"), Stdout: []string{psOut("shop-web-1")}, Repeat: -1},
	)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = f.m.HandleUpdate(ctx, updateCommand())
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("rollback up did not run")
	}
	closed := make(chan struct{})
	go func() {
		f.m.Close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("Close returned before rollback finished")
	case <-time.After(300 * time.Millisecond):
	}
	release()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after rollback")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("update did not finish")
	}
	ups := rec.ups()
	if len(ups) < 2 {
		t.Fatalf("up calls = %d", len(ups))
	}
	if ups[0].ctx.Err() == nil {
		t.Fatal("update context was not cancelled")
	}
	if !rbAlive {
		t.Fatal("rollback context was cancelled")
	}
	assertPhases(t, f.ev, upPulling, upStarting, upRolling, upRolled)
}

func TestSnapshotSweepsStaleDirs(t *testing.T) {
	f := newUpdateFix(t, nil)
	root := filepath.Join(f.state, "updates")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(root, "stale")
	fresh := filepath.Join(root, "fresh")
	if err := os.Mkdir(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(fresh, 0o700); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "oldlink")
	if err := os.Symlink(stale, link); err != nil {
		t.Fatal(err)
	}
	note := filepath.Join(root, "note")
	if err := os.WriteFile(note, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(note, old, old); err != nil {
		t.Fatal(err)
	}
	scriptSuccess(f, composeJSON(false, false))
	if res := f.m.HandleUpdate(context.Background(), updateCommand()); res.GetError() != "" {
		t.Fatalf("update: %s (%s)", res.GetError(), f.ev.lastDetail())
	}
	if _, err := os.Lstat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale directory still present: %v", err)
	}
	if st, err := os.Stat(fresh); err != nil || !st.IsDir() {
		t.Fatalf("fresh directory: %v", err)
	}
	if _, err := os.Lstat(link); err != nil {
		t.Fatalf("symlink removed: %v", err)
	}
	if _, err := os.Stat(note); err != nil {
		t.Fatalf("file removed: %v", err)
	}
}

// projectDocker serves two Compose projects so their updates can overlap.
type projectDocker struct {
	mu    sync.Mutex
	mode  map[string]int
	shop  dockerapi.Labels
	other dockerapi.Labels
}

func (p *projectDocker) setMode(project string, mode int) {
	p.mu.Lock()
	p.mode[project] = mode
	p.mu.Unlock()
}

func (p *projectDocker) InspectContainer(_ context.Context, id string) (dockerapi.ContainerDetail, error) {
	if id != "c1" && id != "c2" {
		return dockerapi.ContainerDetail{ID: id, State: struct {
			Status     string `json:"Status"`
			Running    bool   `json:"Running"`
			OOMKilled  bool   `json:"OOMKilled"`
			ExitCode   int    `json:"ExitCode"`
			StartedAt  string `json:"StartedAt"`
			FinishedAt string `json:"FinishedAt"`
			Health     *struct {
				Status        string `json:"Status"`
				FailingStreak int    `json:"FailingStreak"`
			} `json:"Health"`
		}{Status: "exited"}}, nil
	}
	project := "shop"
	labels := p.shop
	net := "shop_default"
	name := "/shop-web-1"
	if id == "c2" {
		project = "other"
		labels = p.other
		net = "other_default"
		name = "/other-web-1"
	}
	p.mu.Lock()
	mode := p.mode[project]
	p.mu.Unlock()
	img := "sha256:old"
	if mode == 1 {
		img = "sha256:new"
	}
	d := dockerapi.ContainerDetail{ID: id, Name: name, Image: img}
	d.State.Status = "running"
	d.State.Running = true
	d.State.Health = &struct {
		Status        string `json:"Status"`
		FailingStreak int    `json:"FailingStreak"`
	}{Status: "healthy"}
	d.Config.Image = "nginx:1.27"
	d.Config.Labels = labels
	d.HostConfig.NetworkMode = net
	d.NetworkSettings.Networks = map[string]dockerapi.EndpointIP{net: {}}
	return d, nil
}

func (p *projectDocker) InspectImage(_ context.Context, ref string) (dockerapi.ImageDetail, error) {
	switch ref {
	case "sha256:old":
		return dockerapi.ImageDetail{ID: ref, RepoDigests: []string{"nginx@" + runningDigest}}, nil
	case "sha256:new":
		return dockerapi.ImageDetail{ID: ref, RepoDigests: []string{"nginx@" + candidateDigest}}, nil
	default:
		if strings.Contains(ref, "@") {
			return dockerapi.ImageDetail{RepoDigests: []string{ref}}, nil
		}
		return dockerapi.ImageDetail{}, errors.New("missing image")
	}
}

func (p *projectDocker) ListContainers(context.Context, bool) ([]dockerapi.ContainerSummary, error) {
	return []dockerapi.ContainerSummary{
		{ID: "c1", Labels: p.shop},
		{ID: "c2", Labels: p.other},
	}, nil
}

func composeProjectJSON(project string) string {
	return `{"name":"` + project + `","services":{"web":{"image":"nginx:1.27","networks":{"default":null}}},"networks":{"default":{"name":"` + project + `_default"}}}`
}

func TestUpdateLiveSnapshotSurvivesSweep(t *testing.T) {
	f := newUpdateFix(t, nil)
	otherWD := t.TempDir()
	otherFile := filepath.Join(otherWD, "compose.yaml")
	if err := os.WriteFile(otherFile, []byte("services:\n  web:\n    image: nginx:1.27\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	otherLabels := f.docker.labels
	otherLabels.ComposeProject = "other"
	otherLabels.ComposeWorkingDir = otherWD
	otherLabels.ComposeConfigFiles = otherFile
	doc := &projectDocker{mode: map[string]int{}, shop: f.docker.labels, other: otherLabels}
	f.m.cfg.Inspect = doc

	release := make(chan struct{})
	var once sync.Once
	letGo := func() { once.Do(func() { close(release) }) }
	t.Cleanup(letGo)
	entered := make(chan struct{})

	liveDir := filepath.Join(f.state, "updates", "run1")
	snapFile := filepath.Join(liveDir, snapshotName)
	overFile := filepath.Join(liveDir, overrideName)

	f.runner.Add(
		FakeStep{Match: matchProjectSub("shop", "config"), Stdout: []string{composeJSON(false, false)}},
		FakeStep{Match: matchPull(), Repeat: -1},
		FakeStep{Match: matchProjectSub("shop", "up"), Err: errors.New("up failed"), After: func(Cmd) {
			close(entered)
			<-release
		}},
		FakeStep{Match: matchProjectSub("shop", "up"), After: func(Cmd) {
			if _, err := os.Stat(snapFile); err != nil {
				t.Errorf("rollback compose snapshot: %v", err)
			}
			if _, err := os.Stat(overFile); err != nil {
				t.Errorf("rollback override: %v", err)
			}
		}},
		FakeStep{Match: matchProjectSub("other", "config"), Stdout: []string{composeProjectJSON("other")}},
		FakeStep{Match: matchProjectSub("other", "up"), After: func(Cmd) { doc.setMode("other", 1) }},
		FakeStep{Match: matchComposeSub("ps"), Stdout: []string{psOut("shop-web-1")}, Repeat: -1},
	)

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = f.m.HandleUpdate(context.Background(), updateCommand())
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first update did not reach compose up")
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(liveDir, old, old); err != nil {
		t.Fatal(err)
	}
	otherCmd := updateCommand()
	otherCmd.GetUpdateService().RunId = "run2"
	otherCmd.GetUpdateService().ContainerId = "c2"
	if res := f.m.HandleUpdate(context.Background(), otherCmd); res.GetError() != "" {
		t.Fatalf("second update: %s (%s)", res.GetError(), f.ev.lastDetail())
	}
	for _, p := range []string{liveDir, snapFile, overFile} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("live snapshot removed while the first update was in compose up: %s: %v", p, err)
		}
	}
	letGo()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("first update did not finish")
	}
	wantShop := []agentv1.UpdatePhase{upPulling, upStarting, upRolling, upRolled}
	if got := f.ev.phasesFor("run1"); !reflect.DeepEqual(got, wantShop) {
		t.Fatalf("first phases = %v, want %v (last %q)", got, wantShop, f.ev.lastDetail())
	}
	wantOther := []agentv1.UpdatePhase{upPulling, upStarting, upHealthy}
	if got := f.ev.phasesFor("run2"); !reflect.DeepEqual(got, wantOther) {
		t.Fatalf("second phases = %v, want %v (last %q)", got, wantOther, f.ev.lastDetail())
	}
}

func TestUpdateRefusesProtectedContainers(t *testing.T) {
	t.Run("ingress", func(t *testing.T) {
		f := newUpdateFix(t, nil)
		f.m.cfg.IngressContainer = "shop-web-1"
		_ = f.m.HandleUpdate(context.Background(), updateCommand())
		assertPhases(t, f.ev, upRefused)
		if !strings.Contains(f.ev.lastDetail(), "ingress") {
			t.Fatalf("detail = %q", f.ev.lastDetail())
		}
		if len(f.runner.Calls) != 0 {
			t.Fatalf("calls = %v", cmdNames(f.runner.Calls))
		}
	})
	t.Run("agent", func(t *testing.T) {
		f := newUpdateFix(t, nil)
		f.m.cfg.AgentHostname = "agenthost1234"
		cmd := updateCommand()
		cmd.GetUpdateService().ContainerId = "agenthost1234abcd"
		_ = f.m.HandleUpdate(context.Background(), cmd)
		assertPhases(t, f.ev, upRefused)
		if !strings.Contains(f.ev.lastDetail(), "agent") {
			t.Fatalf("detail = %q", f.ev.lastDetail())
		}
		if len(f.runner.Calls) != 0 {
			t.Fatalf("calls = %v", cmdNames(f.runner.Calls))
		}
	})
	t.Run("oneoff", func(t *testing.T) {
		f := newUpdateFix(t, nil)
		f.docker.labels.ComposeOneoff = "True"
		_ = f.m.HandleUpdate(context.Background(), updateCommand())
		assertPhases(t, f.ev, upRefused)
		if !strings.Contains(f.ev.lastDetail(), "one-off") {
			t.Fatalf("detail = %q", f.ev.lastDetail())
		}
		if len(f.runner.Calls) != 0 {
			t.Fatalf("calls = %v", cmdNames(f.runner.Calls))
		}
	})
}

func TestUpdateRefusesInvalidIDs(t *testing.T) {
	t.Run("run id", func(t *testing.T) {
		f := newUpdateFix(t, nil)
		cmd := updateCommand()
		cmd.GetUpdateService().RunId = "bad id"
		_ = f.m.HandleUpdate(context.Background(), cmd)
		assertPhases(t, f.ev, upRefused)
		if !strings.Contains(f.ev.lastDetail(), "run id") {
			t.Fatalf("detail = %q", f.ev.lastDetail())
		}
		if len(f.runner.Calls) != 0 {
			t.Fatalf("calls = %v", cmdNames(f.runner.Calls))
		}
	})
	t.Run("container id", func(t *testing.T) {
		f := newUpdateFix(t, nil)
		cmd := updateCommand()
		cmd.GetUpdateService().ContainerId = "ab..cd"
		_ = f.m.HandleUpdate(context.Background(), cmd)
		assertPhases(t, f.ev, upRefused)
		if !strings.Contains(f.ev.lastDetail(), "container id") {
			t.Fatalf("detail = %q", f.ev.lastDetail())
		}
		if len(f.runner.Calls) != 0 {
			t.Fatalf("calls = %v", cmdNames(f.runner.Calls))
		}
	})
	t.Run("digests equal", func(t *testing.T) {
		f := newUpdateFix(t, nil)
		cmd := updateCommand()
		cmd.GetUpdateService().CandidateDigest = runningDigest
		_ = f.m.HandleUpdate(context.Background(), cmd)
		assertPhases(t, f.ev, upRefused)
		if !strings.Contains(f.ev.lastDetail(), "digest") {
			t.Fatalf("detail = %q", f.ev.lastDetail())
		}
		if len(f.runner.Calls) != 0 {
			t.Fatalf("calls = %v", cmdNames(f.runner.Calls))
		}
	})
}

func TestUpdateRefusesMismatchedImage(t *testing.T) {
	f := newUpdateFix(t, nil)
	f.runner.Add(FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeJSON(false, false)}})
	cmd := updateCommand()
	cmd.GetUpdateService().ImageRef = "redis:7"
	_ = f.m.HandleUpdate(context.Background(), cmd)
	assertPhases(t, f.ev, upRefused)
	if !strings.Contains(f.ev.lastDetail(), "does not match") {
		t.Fatalf("detail = %q", f.ev.lastDetail())
	}
	assertReadOnly(t, f.runner.Calls)
}

func TestDriftRemainingFields(t *testing.T) {
	cases := []struct {
		name string
		edit func(doc, svc map[string]any, c *dockerapi.ContainerDetail)
		want string
	}{
		{"pid", func(_, svc map[string]any, _ *dockerapi.ContainerDetail) { svc["pid"] = "host" }, "pid"},
		{"ipc", func(_, svc map[string]any, _ *dockerapi.ContainerDetail) { svc["ipc"] = "host" }, "ipc"},
		{"cap_add", func(_, svc map[string]any, _ *dockerapi.ContainerDetail) {
			svc["cap_add"] = []any{"NET_ADMIN"}
		}, "capabilities"},
		{"security_opt", func(_, svc map[string]any, _ *dockerapi.ContainerDetail) {
			svc["security_opt"] = []any{"no-new-privileges:true"}
		}, "security_opt"},
		{"devices", func(_, svc map[string]any, _ *dockerapi.ContainerDetail) {
			svc["devices"] = []any{"/dev/ttyUSB0:/dev/ttyUSB0"}
		}, "devices"},
		{"binds", func(_, svc map[string]any, _ *dockerapi.ContainerDetail) {
			svc["volumes"] = []any{"/host/data:/data"}
		}, "bind mounts"},
		{"networks", func(doc, svc map[string]any, _ *dockerapi.ContainerDetail) {
			doc["networks"] = map[string]any{
				"default": map[string]any{"name": "shop_default"},
				"extra":   map[string]any{"name": "shop_extra"},
			}
			svc["networks"] = map[string]any{"default": nil, "extra": nil}
		}, "networks"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc, svc, c := matchingDrift()
			tc.edit(doc, svc, &c)
			assertDrift(t, doc, svc, c, tc.want)
		})
	}
}

func TestUpdateUnhealthyRollsBack(t *testing.T) {
	f := newUpdateFix(t, nil)
	f.runner.Add(
		FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeJSON(false, false)}},
		FakeStep{Match: matchPull()},
		FakeStep{Match: matchComposeSub("up")},
		FakeStep{Match: matchComposeSub("ps"), Stdout: []string{`[{"Name":"shop-web-1","Service":"web","State":"running","Health":"unhealthy","Publishers":[]}]`}},
		FakeStep{Match: matchComposeSub("up"), After: func(Cmd) { f.docker.mode.Store(2) }},
		FakeStep{Match: matchComposeSub("ps"), Stdout: []string{psOut("shop-web-1")}, Repeat: -1},
	)
	_ = f.m.HandleUpdate(context.Background(), updateCommand())
	assertPhases(t, f.ev, upPulling, upStarting, upRolling, upRolled)
	assertNoForbidden(t, f.runner.Calls)
}

func TestUpdateRollbackVerifyFails(t *testing.T) {
	f := newUpdateFix(t, nil)
	f.runner.Add(
		FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeJSON(false, false)}},
		FakeStep{Match: matchPull()},
		FakeStep{Match: matchComposeSub("up"), Err: errors.New("up failed")},
		FakeStep{Match: matchComposeSub("up"), After: func(Cmd) { f.docker.mode.Store(1) }},
		FakeStep{Match: matchComposeSub("ps"), Stdout: []string{psOut("shop-web-1")}, Repeat: -1},
	)
	_ = f.m.HandleUpdate(context.Background(), updateCommand())
	assertPhases(t, f.ev, upPulling, upStarting, upRolling, upRollbackFailed)
	if !strings.Contains(f.ev.lastDetail(), "expected digest") {
		t.Fatalf("detail = %q", f.ev.lastDetail())
	}
	assertNoForbidden(t, f.runner.Calls)
}

func TestUpdateNoHealthCheck(t *testing.T) {
	f := newUpdateFix(t, nil)
	f.docker.tweak = func(d *dockerapi.ContainerDetail) { d.State.Health = nil }
	scriptSuccess(f, composeJSON(false, false))
	if res := f.m.HandleUpdate(context.Background(), updateCommand()); res.GetError() != "" {
		t.Fatalf("result %q detail %q", res.GetError(), f.ev.lastDetail())
	}
	assertPhases(t, f.ev, upPulling, upStarting, upHealthy)
	if !strings.Contains(f.ev.lastDetail(), "running, no health check") {
		t.Fatalf("detail = %q", f.ev.lastDetail())
	}
}

func TestUpdateRequireHealthCheckRefusesBeforePull(t *testing.T) {
	cases := []struct {
		name  string
		tweak func(*dockerapi.ContainerDetail)
	}{
		{"health absent", func(d *dockerapi.ContainerDetail) { d.State.Health = nil }},
		{"health none", func(d *dockerapi.ContainerDetail) {
			d.State.Health = &struct {
				Status        string `json:"Status"`
				FailingStreak int    `json:"FailingStreak"`
			}{Status: "none"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newUpdateFix(t, nil)
			f.docker.tweak = tc.tweak
			scriptSuccess(f, composeJSON(false, false))
			cmd := updateCommand()
			cmd.GetUpdateService().RequireHealthCheck = true
			res := f.m.HandleUpdate(context.Background(), cmd)
			if res.GetError() == "" || !strings.Contains(f.ev.lastDetail(), "service has no health check") {
				t.Fatalf("result %q detail %q", res.GetError(), f.ev.lastDetail())
			}
			assertPhases(t, f.ev, upRefused)
			for _, c := range f.runner.Calls {
				if len(c.Args) > 0 && (c.Args[0] == "pull" || (len(c.Args) > 1 && c.Args[0] == "compose" && containsArg(c.Args, "up"))) {
					t.Fatalf("docker change recorded: %v", c.Args)
				}
			}
		})
	}
}

func containsArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

func TestUpdateRollbackPullsOldDigest(t *testing.T) {
	f := newUpdateFix(t, nil)
	pinned := "nginx@" + runningDigest
	f.docker.failImage = func(ref string) bool { return ref == pinned }
	f.runner.Add(
		FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeJSON(false, false)}},
		FakeStep{Match: matchPull()},
		FakeStep{Match: matchComposeSub("up"), Err: errors.New("up failed")},
		FakeStep{Match: matchPull()},
		FakeStep{Match: matchComposeSub("up"), After: func(Cmd) { f.docker.mode.Store(2) }},
		FakeStep{Match: matchComposeSub("ps"), Stdout: []string{psOut("shop-web-1")}, Repeat: -1},
	)
	_ = f.m.HandleUpdate(context.Background(), updateCommand())
	assertPhases(t, f.ev, upPulling, upStarting, upRolling, upRolled)
	var pulls []string
	for _, c := range f.runner.Calls {
		if len(c.Args) > 0 && c.Args[0] == "pull" {
			if len(c.Args) < 2 {
				t.Fatalf("pull args %v", c.Args)
			}
			pulls = append(pulls, c.Args[1])
		}
	}
	if len(pulls) != 2 || pulls[0] != "nginx@"+candidateDigest || pulls[1] != pinned {
		t.Fatalf("pulls = %v", pulls)
	}
	assertNoForbidden(t, f.runner.Calls)
}

func TestUpdateRemoveLockRefuses(t *testing.T) {
	block := make(chan struct{})
	br := &blockingRunner{FakeRunner: &FakeRunner{}, block: block, entered: make(chan struct{})}
	br.Add(FakeStep{Match: matchComposeSub("config"), Err: errors.New("stopped")})
	f := newUpdateFix(t, br)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = f.m.HandleUpdate(context.Background(), updateCommand())
	}()
	select {
	case <-br.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("update did not reach docker")
	}
	start := time.Now()
	err := f.m.Remove(context.Background(), "shop")
	if time.Since(start) > 2*time.Second {
		t.Fatal("Remove waited instead of refusing")
	}
	if err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("Remove err = %v", err)
	}
	close(block)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("update did not finish")
	}
	assertNoForbidden(t, f.runner.Calls)
}

func TestRollbackBudget(t *testing.T) {
	if got := rollbackBudget(120); got != 180*time.Second {
		t.Fatalf("120s health: %s", got)
	}
	if got := rollbackBudget(240); got != 5*time.Minute {
		t.Fatalf("240s health: %s", got)
	}
	if got := rollbackBudget(1000); got != 5*time.Minute {
		t.Fatalf("1000s health: %s", got)
	}
}

// scriptHappyUpdate scripts config, pull and up for one successful update.
func scriptHappyUpdate(f *updateFix) {
	f.runner.Add(
		FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeJSON(false, false)}},
		FakeStep{Match: matchPull()},
		FakeStep{Match: matchComposeSub("up"), After: func(Cmd) { f.docker.mode.Store(1) }},
	)
}

func updateCommandFor(runID string) *agentv1.Command {
	c := updateCommand()
	c.GetUpdateService().RunId = runID
	c.Id = "cmd-" + runID
	return c
}

// A real Docker run showed that `compose up -f <snapshot> -f <override>` writes
// the agent's own files into the config_files label of the new container, and
// the agent deletes them afterwards. The next update of that service then saw
// "a config path outside the project" and refused: a service could be updated
// only once. The agent remembers the project's files from before its first
// change and uses them when the labels name only its own snapshot.
func TestUpdateAfterAnUpdateUsesTheRecordedFiles(t *testing.T) {
	f := newUpdateFix(t, nil)
	f.runner.Add(FakeStep{Match: matchComposeSub("ps"), Stdout: []string{psOut("shop-web-1")}, Repeat: -1})
	scriptHappyUpdate(f)
	if res := f.m.HandleUpdate(context.Background(), updateCommandFor("run1")); res.GetError() != "" {
		t.Fatalf("first update: %q %q", res.GetError(), f.ev.lastDetail())
	}
	rec := filepath.Join(f.state, "update-projects", "shop.json")
	st, err := os.Stat(rec)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("project record: mode=%v err=%v", st, err)
	}

	// The labels Compose wrote when it recreated the container with the
	// snapshot and the override of the first run.
	f.docker.labels.ComposeConfigFiles = f.snap + "," + f.over
	f.docker.mode.Store(0)
	f.runner.Calls = nil
	scriptHappyUpdate(f)
	res := f.m.HandleUpdate(context.Background(), updateCommandFor("run2"))
	if res.GetError() != "" {
		t.Fatalf("second update: %q %q", res.GetError(), f.ev.lastDetail())
	}
	if got := f.ev.phasesFor("run2"); len(got) == 0 || got[len(got)-1] != upHealthy {
		t.Fatalf("second update phases %v", got)
	}
	first := f.runner.Calls[0].Args
	want := []string{"compose", "-p", "shop", "--project-directory", f.wdReal, "-f", f.fileReal, "config", "--format", "json"}
	if !reflect.DeepEqual(first, want) {
		t.Fatalf("the second update read %v, want the project's own file: %v", first, want)
	}
	assertNoForbidden(t, f.runner.Calls)
}

func TestUpdateRefusedWhenTheFilesAreUnknownAfterAnUpdate(t *testing.T) {
	f := newUpdateFix(t, nil)
	f.docker.labels.ComposeConfigFiles = f.snap + "," + f.over
	res := f.m.HandleUpdate(context.Background(), updateCommandFor("run1"))
	if res.GetError() == "" || !strings.Contains(f.ev.lastDetail(), "compose files unknown") {
		t.Fatalf("result %q detail %q, want a refusal that says the files are unknown", res.GetError(), f.ev.lastDetail())
	}
	assertPhases(t, f.ev, upRefused)
	if len(f.runner.Calls) != 0 {
		t.Fatalf("a refused update ran %v", cmdNames(f.runner.Calls))
	}
}

func TestUpdateRefusedWhenTheRecordIsForAnotherDirectory(t *testing.T) {
	f := newUpdateFix(t, nil)
	f.runner.Add(FakeStep{Match: matchComposeSub("ps"), Stdout: []string{psOut("shop-web-1")}, Repeat: -1})
	scriptHappyUpdate(f)
	if res := f.m.HandleUpdate(context.Background(), updateCommandFor("run1")); res.GetError() != "" {
		t.Fatalf("first update: %q", res.GetError())
	}
	// Same project name, now labelled with a different project directory.
	other := t.TempDir()
	f.docker.labels.ComposeWorkingDir = other
	f.docker.labels.ComposeConfigFiles = f.snap + "," + f.over
	f.runner.Calls = nil
	res := f.m.HandleUpdate(context.Background(), updateCommandFor("run2"))
	if res.GetError() == "" || !strings.Contains(f.ev.lastDetail(), "compose files unknown") {
		t.Fatalf("result %q detail %q, want a refusal", res.GetError(), f.ev.lastDetail())
	}
	if len(f.runner.Calls) != 0 {
		t.Fatalf("a refused update ran %v", cmdNames(f.runner.Calls))
	}
}

// The agent hands Compose the resolved project directory, and Compose writes
// exactly that into the new container's working_dir label. The record must
// therefore hold the resolved directory and files, not the labels of the first
// run: with a symlinked project directory the second update would otherwise
// find a different working_dir and be refused again.
func TestUpdateAfterAnUpdateWithASymlinkedProjectDirectory(t *testing.T) {
	f := newUpdateFix(t, nil)
	link := filepath.Join(t.TempDir(), "project")
	if err := os.Symlink(f.wd, link); err != nil {
		t.Fatal(err)
	}
	f.docker.labels.ComposeWorkingDir = link
	f.docker.labels.ComposeConfigFiles = filepath.Join(link, "compose.yaml")
	f.runner.Add(FakeStep{Match: matchComposeSub("ps"), Stdout: []string{psOut("shop-web-1")}, Repeat: -1})
	scriptHappyUpdate(f)
	if res := f.m.HandleUpdate(context.Background(), updateCommandFor("run1")); res.GetError() != "" {
		t.Fatalf("first update: %q %q", res.GetError(), f.ev.lastDetail())
	}
	// Compose was given the resolved directory (f.wdReal) and wrote that.
	f.docker.labels.ComposeWorkingDir = f.wdReal
	f.docker.labels.ComposeConfigFiles = f.snap + "," + f.over
	f.docker.mode.Store(0)
	f.runner.Calls = nil
	scriptHappyUpdate(f)
	res := f.m.HandleUpdate(context.Background(), updateCommandFor("run2"))
	if res.GetError() != "" {
		t.Fatalf("second update: %q %q", res.GetError(), f.ev.lastDetail())
	}
	want := []string{"compose", "-p", "shop", "--project-directory", f.wdReal, "-f", f.fileReal, "config", "--format", "json"}
	if got := f.runner.Calls[0].Args; !reflect.DeepEqual(got, want) {
		t.Fatalf("the second update read %v, want %v", got, want)
	}
}

// A crash between creating and renaming the temporary file must not block the
// record for good: the temporary name is not a fixed one.
func TestSaveProjectRecordSurvivesALeftoverTemporaryFile(t *testing.T) {
	f := newUpdateFix(t, nil)
	dir := filepath.Join(f.state, "update-projects")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "shop.json.tmp"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := projectRecord{WorkingDir: f.wdReal, ConfigFiles: []string{f.fileReal}}
	if err := f.m.saveProjectRecord("shop", rec); err != nil {
		t.Fatalf("save with a leftover temporary file: %v", err)
	}
	got, err := f.m.loadProjectRecord("shop")
	if err != nil || got.WorkingDir != rec.WorkingDir || !reflect.DeepEqual(got.ConfigFiles, rec.ConfigFiles) {
		t.Fatalf("loaded %+v err %v", got, err)
	}
}

// The override carries the Compose file reference as a label so the image
// check can look for the next candidate after the image is pinned to a digest.
func TestOverrideYAMLKeepsComposeRefLabel(t *testing.T) {
	got := string(overrideYAML("web", "reg.example/app@sha256:abc", "reg.example/app:1"))
	for _, want := range []string{`image: "reg.example/app@sha256:abc"`, "pull_policy: never", `"io.haetae.image-ref": "reg.example/app:1"`, `"io.haetae.pinned-digest": "sha256:abc"`} {
		if !strings.Contains(got, want) {
			t.Errorf("override lacks %q:\n%s", want, got)
		}
	}
	if got := string(overrideYAML("web", "reg.example/app@sha256:abc", "")); strings.Contains(got, "labels") {
		t.Errorf("no ref, no label:\n%s", got)
	}
}
