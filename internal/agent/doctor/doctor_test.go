package doctor

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var fixedNow = time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)

// healthyInput is an Input with every check ok or skipped.
func healthyInput() Input {
	return Input{
		Hostname:     "host1",
		Now:          fixedNow,
		DiskTotal:    1000,
		DiskUsed:     500,
		MemTotal:     1000,
		MemAvailable: 500,
	}
}

func findCheck(t *testing.T, r Report, id string) Check {
	t.Helper()
	for _, c := range r.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("check %q not in report", id)
	return Check{}
}

func boolPtr(b bool) *bool { return &b }

type want struct {
	check    string
	status   Status
	severity string
	items    int
}

func TestEvaluate(t *testing.T) {
	cases := []struct {
		name  string
		in    func() Input
		wants []want
	}{
		{
			name: "healthy host",
			in:   healthyInput,
			wants: []want{
				{"disk", StatusOK, "", 0},
				{"memory", StatusOK, "", 0},
				{"containers_stopped", StatusOK, "", 0},
				{"containers_restarting", StatusOK, "", 0},
				{"misconfig", StatusOK, "", 0},
				{"healthcheck", StatusOK, "", 0},
				{"reboot", StatusSkipped, "", 0},
				{"findings", StatusSkipped, "", 0},
			},
		},
		{
			name: "disk 91 percent is high",
			in: func() Input {
				in := healthyInput()
				in.DiskTotal, in.DiskUsed = 100, 91
				return in
			},
			wants: []want{{"disk", StatusFinding, "high", 0}},
		},
		{
			name: "disk 85 percent is medium",
			in: func() Input {
				in := healthyInput()
				in.DiskTotal, in.DiskUsed = 100, 85
				return in
			},
			wants: []want{{"disk", StatusFinding, "medium", 0}},
		},
		{
			name: "disk exactly 80 percent is medium",
			in: func() Input {
				in := healthyInput()
				in.DiskTotal, in.DiskUsed = 1000, 800
				return in
			},
			wants: []want{{"disk", StatusFinding, "medium", 0}},
		},
		{
			name: "disk 79.9 percent is ok",
			in: func() Input {
				in := healthyInput()
				in.DiskTotal, in.DiskUsed = 1000, 799
				return in
			},
			wants: []want{{"disk", StatusOK, "", 0}},
		},
		{
			name: "disk exactly 90 percent is high",
			in: func() Input {
				in := healthyInput()
				in.DiskTotal, in.DiskUsed = 1000, 900
				return in
			},
			wants: []want{{"disk", StatusFinding, "high", 0}},
		},
		{
			name: "disk host error is could not check",
			in: func() Input {
				in := healthyInput()
				in.HostErr = errors.New("statfs: permission denied")
				return in
			},
			wants: []want{{"disk", StatusCouldNotCheck, "", 0}, {"memory", StatusCouldNotCheck, "", 0}},
		},
		{
			name: "disk total zero is could not check",
			in: func() Input {
				in := healthyInput()
				in.DiskTotal = 0
				return in
			},
			wants: []want{{"disk", StatusCouldNotCheck, "", 0}},
		},
		{
			name: "memory 9 percent available is medium",
			in: func() Input {
				in := healthyInput()
				in.MemTotal, in.MemAvailable = 100, 9
				return in
			},
			wants: []want{{"memory", StatusFinding, "medium", 0}},
		},
		{
			name: "memory exactly 10 percent available is ok",
			in: func() Input {
				in := healthyInput()
				in.MemTotal, in.MemAvailable = 100, 10
				return in
			},
			wants: []want{{"memory", StatusOK, "", 0}},
		},
		{
			name: "memory total zero is could not check",
			in: func() Input {
				in := healthyInput()
				in.MemTotal = 0
				return in
			},
			wants: []want{{"memory", StatusCouldNotCheck, "", 0}},
		},
		{
			name: "container exited with code 137 is a medium finding",
			in: func() Input {
				in := healthyInput()
				in.Containers = []Container{{Name: "/web", State: "exited", ExitCode: 137}}
				return in
			},
			wants: []want{{"containers_stopped", StatusFinding, "medium", 1}},
		},
		{
			name: "container exited with code 0 is ok",
			in: func() Input {
				in := healthyInput()
				in.Containers = []Container{{Name: "job", State: "exited", ExitCode: 0}}
				return in
			},
			wants: []want{{"containers_stopped", StatusOK, "", 0}},
		},
		{
			name: "running container is not stopped",
			in: func() Input {
				in := healthyInput()
				in.Containers = []Container{{Name: "api", State: "running", HasHealthcheck: true}}
				return in
			},
			wants: []want{{"containers_stopped", StatusOK, "", 0}},
		},
		{
			name: "restarting state is a high finding",
			in: func() Input {
				in := healthyInput()
				in.Containers = []Container{{Name: "api", State: "restarting", HasHealthcheck: true}}
				return in
			},
			wants: []want{{"containers_restarting", StatusFinding, "high", 1}},
		},
		{
			name: "restart count 5 is a high finding",
			in: func() Input {
				in := healthyInput()
				in.Containers = []Container{{Name: "api", State: "running", RestartCount: 5, HasHealthcheck: true}}
				return in
			},
			wants: []want{{"containers_restarting", StatusFinding, "high", 1}},
		},
		{
			name: "restart count 4 is ok",
			in: func() Input {
				in := healthyInput()
				in.Containers = []Container{{Name: "api", State: "running", RestartCount: 4, HasHealthcheck: true}}
				return in
			},
			wants: []want{{"containers_restarting", StatusOK, "", 0}},
		},
		{
			name: "misconfigs take the highest severity",
			in: func() Input {
				in := healthyInput()
				in.Containers = []Container{{
					Name: "db", State: "running", HasHealthcheck: true,
					Misconfigs: []Misconfig{
						{Kind: "privileged", Severity: "medium", Detail: "no"},
						{Kind: "docker_socket", Severity: "high", Detail: "mounted"},
					},
				}}
				return in
			},
			wants: []want{{"misconfig", StatusFinding, "high", 2}},
		},
		{
			name:  "no misconfigs is ok",
			in:    healthyInput,
			wants: []want{{"misconfig", StatusOK, "", 0}},
		},
		{
			name: "running container without healthcheck is a low finding",
			in: func() Input {
				in := healthyInput()
				in.Containers = []Container{{Name: "api", State: "running"}}
				return in
			},
			wants: []want{{"healthcheck", StatusFinding, "low", 1}},
		},
		{
			name: "stopped container without healthcheck is ok",
			in: func() Input {
				in := healthyInput()
				in.Containers = []Container{{Name: "api", State: "exited"}}
				return in
			},
			wants: []want{{"healthcheck", StatusOK, "", 0}},
		},
		{
			name:  "reboot nil is skipped",
			in:    healthyInput,
			wants: []want{{"reboot", StatusSkipped, "", 0}},
		},
		{
			name: "reboot required is a medium finding",
			in: func() Input {
				in := healthyInput()
				in.RebootRequired = boolPtr(true)
				return in
			},
			wants: []want{{"reboot", StatusFinding, "medium", 0}},
		},
		{
			name: "reboot not required is ok",
			in: func() Input {
				in := healthyInput()
				in.RebootRequired = boolPtr(false)
				return in
			},
			wants: []want{{"reboot", StatusOK, "", 0}},
		},
		{
			name: "docker error makes the four container checks could not check",
			in: func() Input {
				in := healthyInput()
				in.DockerErr = errors.New("connect: no such file")
				return in
			},
			wants: []want{
				{"containers_stopped", StatusCouldNotCheck, "", 0},
				{"containers_restarting", StatusCouldNotCheck, "", 0},
				{"misconfig", StatusCouldNotCheck, "", 0},
				{"healthcheck", StatusCouldNotCheck, "", 0},
				{"disk", StatusOK, "", 0},
			},
		},
		{
			name:  "findings is always skipped",
			in:    func() Input { return Input{} },
			wants: []want{{"findings", StatusSkipped, "", 0}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := Evaluate(tc.in())
			for _, w := range tc.wants {
				c := findCheck(t, r, w.check)
				if c.Status != w.status {
					t.Errorf("%s: status = %q, want %q (summary %q)", w.check, c.Status, w.status, c.Summary)
				}
				if c.Severity != w.severity {
					t.Errorf("%s: severity = %q, want %q", w.check, c.Severity, w.severity)
				}
				if len(c.Items) != w.items {
					t.Errorf("%s: %d items, want %d", w.check, len(c.Items), w.items)
				}
			}
		})
	}
}

func TestCheckOrderAndHeader(t *testing.T) {
	r := Evaluate(healthyInput())
	want := []string{"disk", "memory", "containers_stopped", "containers_restarting", "misconfig", "healthcheck", "reboot", "findings"}
	if len(r.Checks) != len(want) {
		t.Fatalf("%d checks, want %d", len(r.Checks), len(want))
	}
	for i, id := range want {
		if r.Checks[i].ID != id {
			t.Errorf("check %d = %q, want %q", i, r.Checks[i].ID, id)
		}
	}
	if r.Version != 1 || r.Hostname != "host1" || !r.CheckedAt.Equal(fixedNow) {
		t.Errorf("header = %+v", r)
	}
}

func TestItemsSortedAndNamesStripped(t *testing.T) {
	in := healthyInput()
	in.Containers = []Container{
		{Name: "/web", State: "exited", ExitCode: 1},
		{Name: "api", State: "exited", ExitCode: 2},
	}
	c := findCheck(t, Evaluate(in), "containers_stopped")
	if len(c.Items) != 2 || c.Items[0].Container != "api" || c.Items[1].Container != "web" {
		t.Fatalf("items = %+v", c.Items)
	}
	if c.Items[1].Detail != "exited with code 1" {
		t.Errorf("detail = %q", c.Items[1].Detail)
	}
}

func TestDockerErrSummary(t *testing.T) {
	in := healthyInput()
	in.DockerErr = errors.New("connect: no such file")
	c := findCheck(t, Evaluate(in), "misconfig")
	if c.Summary != "could not check Docker: connect: no such file" {
		t.Errorf("summary = %q", c.Summary)
	}
	if len(c.Items) != 0 {
		t.Errorf("items = %+v, want none", c.Items)
	}
}

func TestExitCode(t *testing.T) {
	mk := func(statuses ...Status) Report {
		r := Report{}
		for _, s := range statuses {
			r.Checks = append(r.Checks, Check{ID: "x", Status: s})
		}
		return r
	}
	cases := []struct {
		name string
		r    Report
		want int
	}{
		{"all ok", mk(StatusOK, StatusOK), 0},
		{"one finding", mk(StatusOK, StatusFinding), 1},
		{"finding and could not check", mk(StatusFinding, StatusCouldNotCheck), 2},
		{"only skipped", mk(StatusSkipped, StatusSkipped), 0},
		{"skipped and ok", mk(StatusSkipped, StatusOK), 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ExitCode(tc.r); got != tc.want {
				t.Errorf("ExitCode = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestTextIsStable(t *testing.T) {
	in := healthyInput()
	in.Containers = []Container{
		{Name: "/web", State: "exited", ExitCode: 1},
		{Name: "api", State: "running"},
	}
	got := Text(Evaluate(in))
	want := "ok disk: disk 50% used\n" +
		"ok memory: memory 50% available\n" +
		"!! containers_stopped: 1 container(s) exited with an error\n" +
		"    web: exited with code 1\n" +
		"ok containers_restarting: no container is restarting\n" +
		"ok misconfig: no misconfigurations\n" +
		"!! healthcheck: 1 running container(s) without a healthcheck\n" +
		"    api: no healthcheck\n" +
		"-- reboot: not known on this distribution\n" +
		"-- findings: needs the Haetae server for details\n"
	if got != want {
		t.Errorf("Text mismatch\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestNoSecretsInOutput(t *testing.T) {
	// Input has no environment field: container env values cannot reach the report.
	in := healthyInput()
	in.Containers = []Container{{
		Name: "db", State: "running",
		Misconfigs: []Misconfig{{Kind: "published_port", Severity: "low", Detail: "0.0.0.0:5432/tcp"}},
	}}
	b, err := json.Marshal(Evaluate(in))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "PASSWORD") || strings.Contains(s, "=") {
		t.Errorf("report contains a secret-like token: %s", s)
	}
}
