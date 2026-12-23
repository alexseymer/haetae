package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	gitRemoteEnv = "COMPOSE_EXPERIMENTAL_GIT_REMOTE"
	ociRemoteEnv = "COMPOSE_EXPERIMENTAL_OCI_REMOTE"

	detailRemote        = "the compose project loads a file from the network (include or extends)"
	detailInputsChanged = "the compose configuration of the service changed since the container was started (for example environment, command or labels)"
	detailInputsUnknown = "cannot check whether the compose configuration of the service changed since the container was started"

	noDepsName = "compose-nodeps.json"
)

var (
	errRemoteResource = errors.New(detailRemote)
	configHashRE      = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// localOnlyEnv makes Compose refuse Git and OCI references in include and
// extends before it fetches anything. The process environment wins over the
// project's .env file, so a project cannot switch it back on.
func localOnlyEnv() []string {
	return []string{gitRemoteEnv + "=false", ociRemoteEnv + "=false"}
}

// runConfig runs one `docker compose config` with remote resources disabled.
// Compose names the variable that would allow the resource in its error; that
// is the only thing read from stderr, which can hold file content.
func (m *Manager) runConfig(ctx context.Context, args []string) (string, error) {
	remote := false
	out, err := m.runCollect(ctx, Cmd{
		Name: "docker", Args: args, Env: localOnlyEnv(),
		Stderr: func(line string) {
			if strings.Contains(line, gitRemoteEnv) || strings.Contains(line, ociRemoteEnv) {
				remote = true
			}
		},
	})
	if err != nil && remote && ctx.Err() == nil {
		return "", errRemoteResource
	}
	return out, err
}

// inputsChanged compares the configuration the container was created from with
// the snapshot the update is about to apply. It returns "" when they are the
// same and a reason otherwise.
//
// The comparison uses Compose's own hash of the service (the config-hash
// label), so the agent never has to read environment values. The hash covers
// everything Compose would recreate the container for, not single keys.
func (m *Manager) inputsChanged(ctx context.Context, in inputsCheck) string {
	if !configHashRE.MatchString(in.label) {
		return detailInputsUnknown
	}
	var over []string
	if in.pinned != "" {
		// An earlier update created this container from the snapshot plus an
		// override. Rebuild that override to get a comparable hash.
		path := filepath.Join(in.snapDir, overrideName)
		if err := writeFile600(path, overrideYAML(in.service, in.pinned, in.composeRef)); err != nil {
			return detailInputsUnknown
		}
		over = []string{path}
	}
	got, err := m.serviceHash(ctx, in, append([]string{filepath.Join(in.snapDir, snapshotName)}, over...))
	if err != nil {
		return detailInputsUnknown
	}
	if got == in.label {
		return ""
	}
	// Older Compose versions (seen with 2.26) hash depends_on, but
	// `up --no-deps`, which every update uses, drops it first.
	if in.svc["depends_on"] == nil {
		return detailInputsChanged
	}
	doc, err := withoutDependsOn(in.config, in.service)
	if err != nil {
		return detailInputsUnknown
	}
	path := filepath.Join(in.snapDir, noDepsName)
	if err := writeFile600(path, doc); err != nil {
		return detailInputsUnknown
	}
	got, err = m.serviceHash(ctx, in, append([]string{path}, over...))
	if err != nil {
		return detailInputsUnknown
	}
	if got != in.label {
		return detailInputsChanged
	}
	return ""
}

type inputsCheck struct {
	project, wd, service string
	snapDir              string         // holds the snapshot already
	config               string         // the snapshot's text
	svc                  map[string]any // the service in the snapshot
	composeRef           string         // image in the Compose file
	pinned               string         // repo@digest an earlier update set, or ""
	label                string         // config-hash label of the container
}

func (m *Manager) serviceHash(ctx context.Context, in inputsCheck, files []string) (string, error) {
	args := []string{"compose", "-p", in.project, "--project-directory", in.wd}
	for _, f := range files {
		args = append(args, "-f", f)
	}
	out, err := m.runConfig(ctx, append(args, "config", "--hash", in.service))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == in.service && configHashRE.MatchString(f[1]) {
			return f[1], nil
		}
	}
	return "", errors.New("no hash in the output")
}

// withoutDependsOn returns the config with the service's depends_on removed.
// Numbers keep their text, so nothing else changes.
func withoutDependsOn(config, service string) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader([]byte(config)))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	services, _ := doc["services"].(map[string]any)
	svc, _ := services[service].(map[string]any)
	if svc == nil {
		return nil, errors.New("service missing")
	}
	delete(svc, "depends_on")
	return json.Marshal(doc)
}

// withNote adds a note to a detail and keeps the anonymous-volume notice last,
// where updateDetail expects it.
func withNote(detail, note string) string {
	if note == "" {
		return detail
	}
	head, suffix := splitVolumeNotice(detail)
	return head + "; " + note + suffix
}
