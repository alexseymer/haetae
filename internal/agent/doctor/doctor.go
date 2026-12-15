// Package doctor evaluates host facts into a read-only health report.
package doctor

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

type Status string

const (
	StatusOK            Status = "ok"
	StatusFinding       Status = "finding"
	StatusCouldNotCheck Status = "could_not_check"
	StatusSkipped       Status = "skipped" // not applicable here; does not change the exit code
)

type Item struct {
	Container string `json:"container,omitempty"` // container name without the leading "/"
	Detail    string `json:"detail"`
}

type Check struct {
	ID       string `json:"id"`
	Status   Status `json:"status"`
	Severity string `json:"severity,omitempty"` // low, medium, high, critical; only for findings
	Summary  string `json:"summary"`
	Items    []Item `json:"items,omitempty"`
}

type Report struct {
	Version   int       `json:"version"` // always 1
	Hostname  string    `json:"hostname"`
	CheckedAt time.Time `json:"checked_at"`
	Checks    []Check   `json:"checks"`
}

type Container struct {
	Name           string
	State          string // running, exited, restarting, paused, created, dead
	ExitCode       int
	RestartCount   int
	HasHealthcheck bool
	Misconfigs     []Misconfig
}

type Misconfig struct{ Kind, Severity, Detail string } // from secfacts kinds

type Input struct {
	Hostname       string
	Now            time.Time
	Containers     []Container
	DockerErr      error  // non-nil: Docker could not be read
	MemTotal       uint64 // bytes; 0 with HostErr set means unknown
	MemAvailable   uint64
	DiskTotal      uint64
	DiskUsed       uint64
	HostErr        error // /proc or statfs could not be read
	RebootRequired *bool // nil: not known on this distribution
}

// Evaluate returns the checks in a fixed order.
func Evaluate(in Input) Report {
	r := Report{
		Version:   1,
		Hostname:  in.Hostname,
		CheckedAt: in.Now,
	}
	r.Checks = append(r.Checks, diskCheck(in), memoryCheck(in))
	if in.DockerErr != nil {
		msg := fmt.Sprintf("could not check Docker: %v", in.DockerErr)
		for _, id := range []string{"containers_stopped", "containers_restarting", "misconfig", "healthcheck"} {
			r.Checks = append(r.Checks, Check{ID: id, Status: StatusCouldNotCheck, Summary: msg})
		}
	} else {
		r.Checks = append(r.Checks,
			stoppedCheck(in.Containers),
			restartingCheck(in.Containers),
			misconfigCheck(in.Containers),
			healthcheckCheck(in.Containers),
		)
	}
	r.Checks = append(r.Checks, rebootCheck(in), Check{
		ID:      "findings",
		Status:  StatusSkipped,
		Summary: "needs the Haetae server for details",
	})
	return r
}

func diskCheck(in Input) Check {
	c := Check{ID: "disk"}
	switch {
	case in.HostErr != nil:
		c.Status, c.Summary = StatusCouldNotCheck, "could not read disk: "+in.HostErr.Error()
	case in.DiskTotal == 0:
		c.Status, c.Summary = StatusCouldNotCheck, "could not read disk: no size reported"
	case in.DiskUsed*100 >= in.DiskTotal*90:
		c.Status, c.Severity = StatusFinding, "high"
	case in.DiskUsed*100 >= in.DiskTotal*80:
		c.Status, c.Severity = StatusFinding, "medium"
	default:
		c.Status = StatusOK
	}
	if c.Status == StatusOK || c.Status == StatusFinding {
		c.Summary = fmt.Sprintf("disk %d%% used", in.DiskUsed*100/in.DiskTotal)
	}
	return c
}

func memoryCheck(in Input) Check {
	c := Check{ID: "memory"}
	switch {
	case in.HostErr != nil:
		c.Status, c.Summary = StatusCouldNotCheck, "could not read memory: "+in.HostErr.Error()
	case in.MemTotal == 0:
		c.Status, c.Summary = StatusCouldNotCheck, "could not read memory: no size reported"
	case in.MemAvailable*100 < in.MemTotal*10:
		c.Status, c.Severity = StatusFinding, "medium"
	default:
		c.Status = StatusOK
	}
	if c.Status == StatusOK || c.Status == StatusFinding {
		c.Summary = fmt.Sprintf("memory %d%% available", in.MemAvailable*100/in.MemTotal)
	}
	return c
}

func stoppedCheck(cs []Container) Check {
	c := Check{ID: "containers_stopped"}
	for _, ct := range cs {
		if ct.State == "exited" && ct.ExitCode != 0 {
			c.Items = append(c.Items, Item{Container: trimName(ct.Name), Detail: fmt.Sprintf("exited with code %d", ct.ExitCode)})
		}
	}
	return finish(c, "no container exited with an error", "%d container(s) exited with an error", "medium")
}

func restartingCheck(cs []Container) Check {
	c := Check{ID: "containers_restarting"}
	for _, ct := range cs {
		switch {
		case ct.State == "restarting":
			c.Items = append(c.Items, Item{Container: trimName(ct.Name), Detail: "restarting"})
		case ct.RestartCount >= 5:
			c.Items = append(c.Items, Item{Container: trimName(ct.Name), Detail: fmt.Sprintf("restart count %d", ct.RestartCount)})
		}
	}
	return finish(c, "no container is restarting", "%d container(s) restarting or restarted often", "high")
}

func misconfigCheck(cs []Container) Check {
	c := Check{ID: "misconfig"}
	top := ""
	for _, ct := range cs {
		for _, m := range ct.Misconfigs {
			c.Items = append(c.Items, Item{Container: trimName(ct.Name), Detail: m.Kind + ": " + m.Detail})
			if severityRank(m.Severity) > severityRank(top) {
				top = m.Severity
			}
		}
	}
	return finish(c, "no misconfigurations", "%d misconfiguration(s)", top)
}

func healthcheckCheck(cs []Container) Check {
	c := Check{ID: "healthcheck"}
	for _, ct := range cs {
		if ct.State == "running" && !ct.HasHealthcheck {
			c.Items = append(c.Items, Item{Container: trimName(ct.Name), Detail: "no healthcheck"})
		}
	}
	return finish(c, "every running container has a healthcheck", "%d running container(s) without a healthcheck", "low")
}

func rebootCheck(in Input) Check {
	c := Check{ID: "reboot"}
	switch {
	case in.RebootRequired == nil:
		c.Status, c.Summary = StatusSkipped, "not known on this distribution"
	case *in.RebootRequired:
		c.Status, c.Severity, c.Summary = StatusFinding, "medium", "reboot required"
	default:
		c.Status, c.Summary = StatusOK, "no reboot required"
	}
	return c
}

// finish sets the status of a list check: a finding with the given severity
// when it has items, ok otherwise. Items are sorted by container, then detail.
func finish(c Check, okSummary, findingFmt, severity string) Check {
	if len(c.Items) == 0 {
		c.Status, c.Summary = StatusOK, okSummary
		return c
	}
	c.Status, c.Severity = StatusFinding, severity
	c.Summary = fmt.Sprintf(findingFmt, len(c.Items))
	sort.SliceStable(c.Items, func(i, j int) bool {
		if c.Items[i].Container != c.Items[j].Container {
			return c.Items[i].Container < c.Items[j].Container
		}
		return c.Items[i].Detail < c.Items[j].Detail
	})
	return c
}

func trimName(n string) string { return strings.TrimPrefix(n, "/") }

func severityRank(s string) int {
	switch s {
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	}
	return 0
}

// ExitCode is 2 if any check could not run, 1 if any check is a finding, else 0.
func ExitCode(r Report) int {
	code := 0
	for _, c := range r.Checks {
		switch c.Status {
		case StatusCouldNotCheck:
			return 2
		case StatusFinding:
			code = 1
		}
	}
	return code
}

// Text renders the report as plain lines without colours.
func Text(r Report) string {
	var b strings.Builder
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "%s %s: %s\n", symbol(c.Status), c.ID, c.Summary)
		for _, it := range c.Items {
			if it.Container != "" {
				fmt.Fprintf(&b, "    %s: %s\n", it.Container, it.Detail)
			} else {
				fmt.Fprintf(&b, "    %s\n", it.Detail)
			}
		}
	}
	return b.String()
}

func symbol(s Status) string {
	switch s {
	case StatusOK:
		return "ok"
	case StatusFinding:
		return "!!"
	case StatusCouldNotCheck:
		return "??"
	default:
		return "--"
	}
}
