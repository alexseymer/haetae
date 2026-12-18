package deploy

import (
	"fmt"
	"sync"
)

// projectLock is one in-flight operation per Compose project name.
// Deploy, remove, restart and update of that project all take it.
// A second operation is refused, not queued.
type projectLock struct {
	mu   sync.Mutex
	held map[string]struct{}
}

func newProjectLock() *projectLock {
	return &projectLock{held: make(map[string]struct{})}
}

// acquire returns a release func, or an error when the project is busy.
// release is safe to call once.
func (p *projectLock) acquire(project string) (func(), error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.held[project]; ok {
		return nil, fmt.Errorf("another operation is already running for project %s", project)
	}
	p.held[project] = struct{}{}
	return func() {
		p.mu.Lock()
		delete(p.held, project)
		p.mu.Unlock()
	}, nil
}
