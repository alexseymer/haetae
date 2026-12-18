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

	"github.com/alexseymer/haetae/internal/agent/dockerapi"
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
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

func (u *updateEvents) lastDetail() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.ev) == 0 {
		return ""
	}
	return u.ev[len(u.ev)-1].GetDetail()
}

// stepClock moves one millisecond per call so the health poll exits after
// one compose ps (HealthWindow is 1ms and the second reading is not before
// the deadline).
func stepClock() func() time.Time {
	var n int64
	start := time.Unix(1_700_000_000, 0)
	return func() time.Time {
		n++
		return start.Add(time.Duration(n) * time.Millisecond)
	}
}

type scriptDocker struct {
	mu         sync.Mutex
	mode       atomic.Int32 // 0 running digest, 1 candidate, 2 back to running
	replicas   bool
	badReplica bool
	digestFor  string // if set, sha256:old reports this digest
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
	return d, nil
}

func (s *scriptDocker) InspectImage(_ context.Context, ref string) (dockerapi.ImageDetail, error) {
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
