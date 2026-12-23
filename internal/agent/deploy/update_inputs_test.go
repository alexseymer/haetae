package deploy

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

var (
	hashA = strings.Repeat("1", 64)
	hashB = strings.Repeat("2", 64)
)

func policyRun(f *updateFix) string {
	cmd := updateCommand()
	cmd.GetUpdateService().RequireHealthCheck = true
	return f.m.HandleUpdate(context.Background(), cmd).GetError()
}

func personRun(f *updateFix) string {
	return f.m.HandleUpdate(context.Background(), updateCommand()).GetError()
}

// scriptHash answers the n-th `config --hash` with the n-th value.
func scriptHash(f *updateFix, hashes ...string) {
	for _, h := range hashes {
		f.runner.Add(FakeStep{Match: matchComposeSub("--hash"), Stdout: []string{"web " + h}})
	}
}

func hashCalls(f *updateFix) [][]string {
	var out [][]string
	for _, c := range f.runner.Calls {
		if slices.Contains(c.Args, "--hash") {
			out = append(out, c.Args)
		}
	}
	return out
}

func assertNotChanged(t *testing.T, f *updateFix) {
	t.Helper()
	assertPhases(t, f.ev, upRefused)
	for _, c := range f.runner.Calls {
		if !slices.Contains(c.Args, "config") {
			t.Fatalf("a refused update ran %v", c.Args)
		}
	}
	if _, err := os.Stat(f.snap); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("snapshot left behind: %v", err)
	}
}

func TestUpdateInputsUnchanged(t *testing.T) {
	for name, run := range map[string]func(*updateFix) string{"policy": policyRun, "person": personRun} {
		t.Run(name, func(t *testing.T) {
			f := newUpdateFix(t, nil)
			f.docker.labels.ComposeConfigHash = hashA
			scriptHash(f, hashA)
			scriptSuccess(f, composeJSON(false, false))
			if e := run(f); e != "" {
				t.Fatalf("error %q", e)
			}
			assertPhases(t, f.ev, upPulling, upStarting, upHealthy)
			if f.ev.contains("compose configuration") {
				t.Fatalf("detail %q", f.ev.lastDetail())
			}
			calls := hashCalls(f)
			want := []string{"compose", "-p", "shop", "--project-directory", f.wdReal, "-f", f.snap, "config", "--hash", "web"}
			if len(calls) != 1 || !slices.Equal(calls[0], want) {
				t.Fatalf("hash calls %v, want %v", calls, want)
			}
		})
	}
}

func TestUpdateInputsChangedOrUnknown(t *testing.T) {
	cases := []struct {
		name, label string
		script      func(*updateFix)
		want        string
	}{
		{"changed", hashA, func(f *updateFix) { scriptHash(f, hashB) }, detailInputsChanged},
		{"no label", "", func(*updateFix) {}, detailInputsUnknown},
		{"label is not a hash", "x", func(*updateFix) {}, detailInputsUnknown},
		{"hash command fails", hashA, func(f *updateFix) {
			f.runner.Add(FakeStep{Match: matchComposeSub("--hash"), Stdout: []string{"web " + hashA}, Err: errors.New("exit status 1")})
		}, detailInputsUnknown},
		{"hash of another service", hashA, func(f *updateFix) {
			f.runner.Add(FakeStep{Match: matchComposeSub("--hash"), Stdout: []string{"db " + hashA}})
		}, detailInputsUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name+" policy", func(t *testing.T) {
			f := newUpdateFix(t, nil)
			f.docker.labels.ComposeConfigHash = tc.label
			tc.script(f)
			scriptSuccess(f, composeJSON(false, false))
			if e := policyRun(f); e != tc.want {
				t.Fatalf("error %q, want %q", e, tc.want)
			}
			assertNotChanged(t, f)
		})
		t.Run(tc.name+" person", func(t *testing.T) {
			f := newUpdateFix(t, nil)
			f.docker.labels.ComposeConfigHash = tc.label
			tc.script(f)
			scriptSuccess(f, composeJSON(false, false))
			if e := personRun(f); e != "" {
				t.Fatalf("error %q", e)
			}
			assertPhases(t, f.ev, upPulling, upStarting, upHealthy)
			d := f.ev.lastDetail()
			if !strings.HasPrefix(d, "healthy; "+tc.want) || !strings.Contains(d, anonVolume) {
				t.Fatalf("detail %q", d)
			}
		})
	}
}

// The rollback runs the old image with the new configuration, so its result
// carries the note too.
func TestUpdateInputsNoteOnRollback(t *testing.T) {
	f := newUpdateFix(t, nil)
	f.docker.labels.ComposeConfigHash = hashA
	scriptHash(f, hashB)
	f.runner.Add(
		FakeStep{Match: matchComposeSub("config"), Stdout: []string{composeJSON(false, false)}},
		FakeStep{Match: matchPull()},
		FakeStep{Match: matchComposeSub("up"), Err: errors.New("exit status 1")},
		FakeStep{Match: matchComposeSub("up"), After: func(Cmd) { f.docker.mode.Store(2) }},
		FakeStep{Match: matchComposeSub("ps"), Stdout: []string{psOut("shop-web-1")}, Repeat: -1},
	)
	personRun(f)
	assertPhases(t, f.ev, upPulling, upStarting, upRolling, upRolled)
	if d := f.ev.lastDetail(); !strings.HasPrefix(d, "rolled back; "+detailInputsChanged) || !strings.Contains(d, anonVolume) {
		t.Fatalf("detail %q", d)
	}
}

// Compose 2.26 hashes depends_on, but not when `up --no-deps` created the
// container. Only a service with depends_on gets the second comparison.
func TestUpdateInputsDependsOn(t *testing.T) {
	config := composeDoc(`,"depends_on":{"db":{"condition":"service_started"}},"mem_limit":9007199254740993`, "")
	for name, tc := range map[string]struct {
		second string
		want   string
	}{
		"same without depends_on":    {hashA, ""},
		"changed without depends_on": {strings.Repeat("3", 64), detailInputsChanged},
	} {
		t.Run(name, func(t *testing.T) {
			f := newUpdateFix(t, nil)
			f.docker.labels.ComposeConfigHash = hashA
			scriptHash(f, hashB)
			var seen string
			f.runner.Add(FakeStep{Match: matchComposeSub("--hash"), Stdout: []string{"web " + tc.second}, After: func(c Cmd) {
				b, err := os.ReadFile(c.Args[slices.Index(c.Args, "-f")+1])
				if err != nil {
					t.Error(err)
				}
				seen = string(b)
			}})
			scriptSuccess(f, config)
			if e := policyRun(f); e != tc.want {
				t.Fatalf("error %q, want %q", e, tc.want)
			}
			if strings.Contains(seen, "depends_on") || !strings.Contains(seen, "nginx:1.27") || !strings.Contains(seen, "9007199254740993") {
				t.Fatalf("second comparison read %q", seen)
			}
		})
	}
}

// A container an update created carries the hash of the snapshot plus the
// override that pinned it.
func TestUpdateInputsAfterAnUpdate(t *testing.T) {
	f := newUpdateFix(t, nil)
	f.docker.labels.ComposeConfigHash = hashA
	f.docker.labels.HaetaePinnedDigest = runningDigest
	var over string
	f.runner.Add(FakeStep{Match: matchComposeSub("--hash"), Stdout: []string{"web " + hashA}, After: func(c Cmd) {
		if !slices.Contains(c.Args, f.over) {
			t.Errorf("hash without the override: %v", c.Args)
		}
		b, err := os.ReadFile(f.over)
		if err != nil {
			t.Error(err)
		}
		over = string(b)
	}})
	scriptSuccess(f, composeJSON(false, false))
	if e := policyRun(f); e != "" {
		t.Fatalf("error %q", e)
	}
	if want := string(overrideYAML("web", "nginx@"+runningDigest, "nginx:1.27")); over != want {
		t.Fatalf("override %q, want %q", over, want)
	}
}

func TestUpdateRefusesRemoteResources(t *testing.T) {
	for name, line := range map[string]string{
		"git Compose 5":    `git remote resource is disabled by "COMPOSE_EXPERIMENTAL_GIT_REMOTE"`,
		"oci Compose 5":    `OCI remote resource is disabled by "COMPOSE_EXPERIMENTAL_OCI_REMOTE"`,
		"git Compose 2.26": `experimental git remote resource is disabled. "COMPOSE_EXPERIMENTAL_GIT_REMOTE" must be set`,
		"oci Compose 2.26": `experimental OCI remote resource is disabled. "COMPOSE_EXPERIMENTAL_OCI_REMOTE" must be set`,
	} {
		for who, run := range map[string]func(*updateFix) string{"policy": policyRun, "person": personRun} {
			t.Run(name+" "+who, func(t *testing.T) {
				f := newUpdateFix(t, nil)
				f.runner.Add(FakeStep{Match: matchComposeSub("config"), Stderr: []string{line + " s3cret"}, Err: errors.New("exit status 1")})
				if e := run(f); e != detailRemote {
					t.Fatalf("error %q, want %q", e, detailRemote)
				}
				assertNotChanged(t, f)
				env := f.runner.Calls[0].Env
				if !slices.Contains(env, "COMPOSE_EXPERIMENTAL_GIT_REMOTE=false") || !slices.Contains(env, "COMPOSE_EXPERIMENTAL_OCI_REMOTE=false") {
					t.Fatalf("env %v", env)
				}
			})
		}
	}
}

// Any other failure stays a failure, and stderr never reaches the detail.
func TestUpdateConfigFailureIsNotARemoteResource(t *testing.T) {
	f := newUpdateFix(t, nil)
	f.runner.Add(FakeStep{Match: matchComposeSub("config"), Stderr: []string{"yaml: s3cret"}, Err: errors.New("exit status 1")})
	if e := personRun(f); e != "compose config failed: exit status 1" {
		t.Fatalf("error %q", e)
	}
	assertPhases(t, f.ev, upFailed)
}
