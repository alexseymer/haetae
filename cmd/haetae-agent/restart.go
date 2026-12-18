package main

import (
	"context"
	"errors"
	"strings"

	"github.com/alexseymer/haetae/internal/agent/dockerapi"
)

// restarter is the part of the Docker client restartContainer needs.
type restarter interface {
	InspectContainer(ctx context.Context, id string) (dockerapi.ContainerDetail, error)
	RestartContainer(ctx context.Context, id string) error
}

// projectLocker is the per-Compose-project operation lock. A second
// operation is refused, not queued. Nil skips the lock (tests).
type projectLocker interface {
	AcquireProject(project string) (release func(), err error)
}

// restartGuard restarts containers except the ones the agent depends on: the
// Caddy ingress container it manages and, when it runs in a container, its own
// (a container's hostname is the short id by default).
type restartGuard struct {
	docker    restarter
	caddyName string
	hostname  string
	projects  projectLocker
}

func (g restartGuard) restart(ctx context.Context, ref string) error {
	d, err := g.docker.InspectContainer(ctx, ref)
	if err != nil {
		return err
	}
	name := strings.TrimPrefix(d.Name, "/")
	if g.caddyName != "" && name == g.caddyName {
		return errors.New("refused: the ingress container is managed by the agent")
	}
	if g.hostname != "" && len(g.hostname) >= 12 && strings.HasPrefix(d.ID, g.hostname) {
		return errors.New("refused: the agent's own container")
	}
	if project := d.Config.Labels.ComposeProject; project != "" && g.projects != nil {
		release, err := g.projects.AcquireProject(project)
		if err != nil {
			return err
		}
		defer release()
	}
	// Restart by the resolved id so a name cannot change meaning between
	// the check and the call.
	return g.docker.RestartContainer(ctx, d.ID)
}
