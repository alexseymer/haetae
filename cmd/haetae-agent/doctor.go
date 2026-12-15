package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/alexseymer/haetae/internal/agent/dockerapi"
	dr "github.com/alexseymer/haetae/internal/agent/doctor"
	"github.com/alexseymer/haetae/internal/agent/hoststats"
	"github.com/alexseymer/haetae/internal/agent/secfacts"
)

// rootFS is the root the reboot marker files are read from. Tests point it at a temp dir.
var rootFS = "/"

// doctorDockerTimeout bounds all Docker calls of one doctor run.
const doctorDockerTimeout = 20 * time.Second

// doctor runs the read-only host check. It returns the exit code: 0 ok,
// 1 a finding, 2 a check could not run or the flags are wrong.
func doctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print the report as JSON")
	defaultSocket := os.Getenv(envAgentDockerSocket)
	if defaultSocket == "" {
		defaultSocket = defaultDockerSocket
	}
	dockerSocket := fs.String("docker-socket", defaultSocket, "Docker Engine API socket (env "+envAgentDockerSocket+")")
	procRoot := fs.String("proc-root", "/proc", "proc filesystem to read host metrics from")
	diskPath := fs.String("disk-path", "/", "filesystem whose usage is reported")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	in := dr.Input{Now: time.Now().UTC()}
	if h, err := os.Hostname(); err == nil {
		in.Hostname = h
	}
	in.Containers, in.DockerErr = doctorContainers(*dockerSocket)

	if s, err := hoststats.NewCollector(*procRoot, *diskPath).Sample(); err != nil {
		in.HostErr = err
	} else {
		in.MemTotal, in.MemAvailable = s.MemTotal, s.MemAvailable
		in.DiskTotal, in.DiskUsed = s.DiskTotal, s.DiskUsed
	}
	in.RebootRequired = rebootRequired()

	r := dr.Evaluate(in)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(r); err != nil {
			_, _ = fmt.Fprintf(stderr, "doctor: %v\n", err)
			return 2
		}
	} else if _, err := fmt.Fprint(stdout, dr.Text(r)); err != nil {
		_, _ = fmt.Fprintf(stderr, "doctor: %v\n", err)
		return 2
	}
	return dr.ExitCode(r)
}

// doctorContainers lists the containers and inspects each one with GET calls only.
// The first error stops the Docker part and is returned.
func doctorContainers(socket string) ([]dr.Container, error) {
	ctx, cancel := context.WithTimeout(context.Background(), doctorDockerTimeout)
	defer cancel()
	c := dockerapi.New(socket)
	list, err := c.ListContainers(ctx, true)
	if err != nil {
		return nil, err
	}
	out := make([]dr.Container, 0, len(list))
	for _, s := range list {
		detail, err := c.InspectContainer(ctx, s.ID)
		if err != nil {
			return nil, err
		}
		ct := dr.Container{
			Name:           detail.Name,
			State:          detail.State.Status,
			ExitCode:       detail.State.ExitCode,
			RestartCount:   detail.RestartCount,
			HasHealthcheck: detail.State.Health != nil,
		}
		for _, m := range secfacts.FromInspect(s.ID, detail, secfacts.CaddyPorts{}) {
			ct.Misconfigs = append(ct.Misconfigs, dr.Misconfig{Kind: m.Kind, Severity: m.Severity, Detail: m.Detail})
		}
		out = append(out, ct)
	}
	return out, nil
}

// rebootRequired reports the reboot marker of Debian-based hosts. It returns
// nil on other distributions, where the marker is not known.
func rebootRequired() *bool {
	t, f := true, false
	if _, err := os.Stat(filepath.Join(rootFS, "/var/run/reboot-required")); err == nil {
		return &t
	}
	if _, err := os.Stat(filepath.Join(rootFS, "/etc/debian_version")); err == nil {
		return &f
	}
	return nil
}
