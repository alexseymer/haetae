package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/alexseymer/haetae/internal/agent/dockerapi"
	"github.com/alexseymer/haetae/internal/deployspec"
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
)

// DockerInspector is the Engine API read surface an update uses.
// *dockerapi.Client implements it.
type DockerInspector interface {
	InspectContainer(ctx context.Context, id string) (dockerapi.ContainerDetail, error)
	InspectImage(ctx context.Context, ref string) (dockerapi.ImageDetail, error)
	ListContainers(ctx context.Context, all bool) ([]dockerapi.ContainerSummary, error)
}

const (
	detailNotCompose = "not a Compose container"
	detailUnreadable = "compose files not readable by the agent"
	detailUpToDate   = "already up to date"
	detailDigest     = "running image is not the expected digest"
	detailBuild      = "service has a build section"
	detailDrift      = "compose file drifted"
	detailSymlink    = "config path contains a symlink"
	detailOutside    = "config path is outside the project"
	detailNotAbs     = "config path is not a clean absolute path"
	detailOneoff     = "one-off container"
	detailIngress    = "the ingress container is managed by the agent"
	detailSelf       = "the agent's own container"

	defaultUpdateHealth = 120
	maxDetailBytes      = 500
	maxConfigBytes      = 1 << 20
	maxComposeFiles     = 8
	snapshotMaxAge      = time.Hour
	rollbackSlack       = 60 * time.Second
	maxRollbackWait     = 5 * time.Minute

	snapshotName = "compose.json"
	overrideName = "override.yaml"
)

const (
	upPulling        = agentv1.UpdatePhase_UPDATE_PHASE_PULLING
	upStarting       = agentv1.UpdatePhase_UPDATE_PHASE_STARTING
	upHealthy        = agentv1.UpdatePhase_UPDATE_PHASE_HEALTHY
	upRolling        = agentv1.UpdatePhase_UPDATE_PHASE_ROLLING_BACK
	upRolled         = agentv1.UpdatePhase_UPDATE_PHASE_ROLLED_BACK
	upRollbackFailed = agentv1.UpdatePhase_UPDATE_PHASE_ROLLBACK_FAILED
	upFailed         = agentv1.UpdatePhase_UPDATE_PHASE_FAILED
	upRefused        = agentv1.UpdatePhase_UPDATE_PHASE_REFUSED
)

var (
	digestRE = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	runIDRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,80}$`)
	idRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
)

// HandleUpdate applies one Compose service image update and rolls it back
// when the service does not come up healthy. It never deletes volumes.
func (m *Manager) HandleUpdate(ctx context.Context, cmd *agentv1.Command) *agentv1.CommandResult {
	res := &agentv1.CommandResult{}
	runID := ""
	if cmd != nil {
		res.CommandId = cmd.GetId()
		if cmd.GetUpdateService() != nil {
			runID = cmd.GetUpdateService().GetRunId()
		}
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		res.Error = m.emitUpdate(runID, upRefused, "agent stopped")
		return res
	}
	m.wg.Add(1)
	m.mu.Unlock()
	defer m.wg.Done()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() {
		select {
		case <-m.ctx.Done():
			cancel()
		case <-done:
		}
	}()
	defer close(done)

	phase, detail := m.applyUpdate(ctx, cmd)
	detail = m.emitUpdate(runID, phase, detail)
	if phase != upHealthy {
		res.Error = detail
	}
	return res
}

func (m *Manager) applyUpdate(ctx context.Context, cmd *agentv1.Command) (agentv1.UpdatePhase, string) {
	if cmd == nil || cmd.GetUpdateService() == nil {
		return upRefused, "update is required"
	}
	up := cmd.GetUpdateService()
	runID := up.GetRunId()
	if !runIDRE.MatchString(runID) {
		return upRefused, "run id is invalid"
	}
	if !idRE.MatchString(up.GetContainerId()) || strings.Contains(up.GetContainerId(), "..") {
		return upRefused, "container id is invalid"
	}
	repo, ok := imageRepo(up.GetImageRef())
	if !ok {
		return upRefused, "image ref is invalid"
	}
	running := up.GetRunningDigest()
	candidate := up.GetCandidateDigest()
	if !digestRE.MatchString(running) || !digestRE.MatchString(candidate) || running == candidate {
		return upRefused, "digest is invalid"
	}
	if m.cfg.Runner == nil || m.cfg.Inspect == nil {
		return upRefused, "docker is not available"
	}
	if err := ctx.Err(); err != nil {
		return upFailed, "agent stopped"
	}

	ctr, err := m.cfg.Inspect.InspectContainer(ctx, up.GetContainerId())
	if err != nil {
		return upFailed, "cannot inspect container"
	}
	if name := strings.TrimPrefix(ctr.Name, "/"); m.cfg.IngressContainer != "" && name == m.cfg.IngressContainer {
		return upRefused, detailIngress
	}
	if len(m.cfg.AgentHostname) >= 12 && strings.HasPrefix(ctr.ID, m.cfg.AgentHostname) {
		return upRefused, detailSelf
	}
	labels := ctr.Config.Labels
	if strings.EqualFold(labels.ComposeOneoff, "true") {
		return upRefused, detailOneoff
	}
	project := labels.ComposeProject
	service := labels.ComposeService
	if project == "" || service == "" || labels.ComposeWorkingDir == "" || labels.ComposeConfigFiles == "" {
		return upRefused, detailNotCompose
	}
	if err := deployspec.ProjectName(project); err != nil {
		return upRefused, "project name is invalid"
	}
	if err := deployspec.Service(service); err != nil {
		return upRefused, "service name is invalid"
	}
	files, detail := splitConfigFiles(labels.ComposeConfigFiles)
	if detail != "" {
		return upRefused, detail
	}
	// After an earlier update the labels name the agent's own snapshot files.
	// Use the files it recorded before that first change instead.
	fromRecord := false
	if m.ownSnapshotFiles(files) {
		rec, err := m.loadProjectRecord(project)
		if err != nil || rec.WorkingDir != labels.ComposeWorkingDir {
			return upRefused, detailFilesUnknown
		}
		files, fromRecord = rec.ConfigFiles, true
	}
	wd, fileReals, detail := resolveProjectPaths(labels.ComposeWorkingDir, files)
	if detail != "" {
		return upRefused, detail
	}

	release, err := m.AcquireProject(project)
	if err != nil {
		return upRefused, err.Error()
	}
	defer release()

	img, err := m.cfg.Inspect.InspectImage(ctx, ctr.Image)
	if err != nil {
		return upFailed, "cannot inspect image"
	}
	manifest := manifestDigest(ctr)
	if hasDigest(img, manifest, candidate) {
		return upRefused, detailUpToDate
	}
	if !hasDigest(img, manifest, running) {
		return upRefused, detailDigest
	}
	vols := anonymousVolumes(ctr.Mounts)

	configText, err := m.composeConfig(ctx, project, wd, fileReals)
	if errors.Is(err, errRemoteResource) {
		return upRefused, detailRemote
	}
	if err != nil {
		return upFailed, "compose config failed: " + err.Error()
	}
	doc, svc, err := serviceDoc(configText, service)
	if err != nil {
		return upFailed, "compose config is not valid"
	}
	if v, exists := svc["build"]; exists && v != nil {
		return upRefused, detailBuild
	}
	composeRef, _ := svc["image"].(string)
	if !sameRepo(composeRef, up.GetImageRef()) {
		return upRefused, "image ref does not match the compose service"
	}
	if driftReason(doc, svc, project, ctr) != "" {
		return upRefused, detailDrift
	}
	if up.GetRequireHealthCheck() && noHealthCheck(ctr) {
		return upRefused, "service has no health check"
	}

	// Register before Mkdir. A concurrent update of another project sweeps this
	// directory by age, and compose up --wait does not touch its mtime.
	m.registerSnap(runID)
	defer func() {
		defer m.unregisterSnap(runID)
		removeSnapshot(m.cfg.StateDir, filepath.Join(m.cfg.StateDir, "updates", runID))
	}()
	snapDir, err := m.snapshotDir(runID, wd)
	if err != nil {
		return upFailed, "cannot write snapshot"
	}
	snap := filepath.Join(snapDir, snapshotName)
	over := filepath.Join(snapDir, overrideName)
	if err := writeFile600(snap, []byte(configText)); err != nil {
		return upFailed, "cannot write snapshot"
	}
	pinned := ""
	if digestRE.MatchString(labels.HaetaePinnedDigest) {
		pinned = repo + "@" + labels.HaetaePinnedDigest
	}
	note := m.inputsChanged(ctx, inputsCheck{
		project: project, wd: wd, service: service, snapDir: snapDir, config: configText, svc: svc,
		composeRef: composeRef, pinned: pinned, label: labels.ComposeConfigHash,
	})
	if ctx.Err() != nil {
		return upFailed, "agent stopped"
	}
	// Nobody looks at a run a policy started, so it may change the image and
	// nothing else. A person who asked for the update gets the note instead.
	if up.GetRequireHealthCheck() && note != "" {
		return upRefused, note
	}

	// The files are validated and the service is as the file says. Remember
	// them before the first change; a later update needs them (see
	// update_project.go). A record from labels that name the project's own
	// files is renewed each time, so an edit of the project is picked up.
	if !fromRecord {
		// The resolved directory and files, not the labels: Compose is given the
		// resolved directory and writes exactly that into the next label.
		if err := m.saveProjectRecord(project, projectRecord{WorkingDir: wd, ConfigFiles: fileReals}); err != nil {
			return upFailed, "cannot record the project files"
		}
	}

	m.emitUpdate(runID, upPulling, "pulling")
	if err := m.cfg.Runner.Run(ctx, Cmd{Name: "docker", Args: []string{"pull", repo + "@" + candidate}}); err != nil {
		return upFailed, "pull failed: " + err.Error()
	}

	if err := writeFile600(over, overrideYAML(service, repo+"@"+candidate, composeRef)); err != nil {
		return upFailed, "cannot write override"
	}

	timeout := healthTimeout(up.GetHealthSeconds())
	m.emitUpdate(runID, upStarting, "starting")
	startErr := m.composeUp(ctx, project, wd, snap, over, service, timeout)
	if startErr == nil {
		startErr = m.waitServiceHealthy(ctx, project, snap, service)
	}
	if startErr == nil {
		noCheck, verr := m.verifyContainers(ctx, project, service, candidate)
		if verr == nil {
			detail := "healthy"
			if noCheck {
				detail = "running, no health check"
			}
			return upHealthy, withVols(withNote(detail, note), vols)
		}
		startErr = verr
	}
	phase, detail := m.rollback(ctx, runID, project, service, wd, snap, over, repo, composeRef, running, timeout, vols, startErr)
	return phase, withNote(detail, note)
}

// rollback puts the previous digest back with the same compose up and checks
// that every container of the service runs it and is healthy.
func (m *Manager) rollback(ctx context.Context, runID, project, service, wd, snap, over, repo, composeRef, running string, timeout uint32, vols []string, startErr error) (agentv1.UpdatePhase, string) {
	m.emitUpdate(runID, upRolling, "start failed: "+startErr.Error())
	// The update context may already be cancelled (agent stopping, or the
	// deadline cut the up). Rollback still has to put the old digest back.
	rbCtx, rbCancel := rollbackContext(ctx, timeout)
	defer rbCancel()
	pinned := repo + "@" + running
	if _, err := m.cfg.Inspect.InspectImage(rbCtx, pinned); err != nil {
		if perr := m.cfg.Runner.Run(rbCtx, Cmd{Name: "docker", Args: []string{"pull", pinned}}); perr != nil {
			return upRollbackFailed, withVols(bothErr(startErr, perr), vols)
		}
	}
	if err := writeFile600(over, overrideYAML(service, pinned, composeRef)); err != nil {
		return upRollbackFailed, withVols(bothErr(startErr, err), vols)
	}
	if err := m.composeUp(rbCtx, project, wd, snap, over, service, timeout); err != nil {
		return upRollbackFailed, withVols(bothErr(startErr, err), vols)
	}
	if err := m.waitServiceHealthy(rbCtx, project, snap, service); err != nil {
		return upRollbackFailed, withVols(bothErr(startErr, err), vols)
	}
	if _, err := m.verifyContainers(rbCtx, project, service, running); err != nil {
		return upRollbackFailed, withVols(bothErr(startErr, err), vols)
	}
	return upRolled, withVols("rolled back", vols)
}

// rollbackContext is not cancelled when the update context is. Its deadline
// is the health budget plus a minute, and never more than five minutes.
func rollbackContext(parent context.Context, healthSec uint32) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(parent), rollbackBudget(healthSec))
}

func rollbackBudget(healthSec uint32) time.Duration {
	if healthSec > uint32(maxRollbackWait/time.Second) {
		return maxRollbackWait
	}
	d := time.Duration(healthSec)*time.Second + rollbackSlack
	if d > maxRollbackWait {
		return maxRollbackWait
	}
	return d
}

func (m *Manager) composeConfig(ctx context.Context, project, wd string, files []string) (string, error) {
	args := []string{"compose", "-p", project, "--project-directory", wd}
	for _, f := range files {
		args = append(args, "-f", f)
	}
	args = append(args, "config", "--format", "json")
	return m.runConfig(ctx, args)
}

func (m *Manager) composeUp(ctx context.Context, project, wd, snap, over, service string, timeout uint32) error {
	return m.cfg.Runner.Run(ctx, Cmd{
		Name: "docker",
		Args: []string{
			"compose", "-p", project, "--project-directory", wd,
			"-f", snap, "-f", over,
			"up", "-d", "--no-deps", "--pull", "never",
			"--wait", "--wait-timeout", strconv.FormatUint(uint64(timeout), 10),
			service,
		},
	})
}

// waitServiceHealthy reuses composePS and allHealthy for the target service
// only. The compose --wait already ran; this is the short poll on top.
func (m *Manager) waitServiceHealthy(ctx context.Context, project, composeFile, service string) error {
	deadline := m.cfg.Now().Add(m.cfg.HealthWindow)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		services, err := m.composePS(ctx, project, composeFile)
		if err != nil {
			return err
		}
		var mine []composePS
		for _, s := range services {
			if s.Service == service {
				mine = append(mine, s)
			}
		}
		if err := allHealthy(mine); err != nil {
			return err
		}
		if !m.cfg.Now().Before(deadline) {
			return nil
		}
		timer := time.NewTimer(healthPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (m *Manager) verifyContainers(ctx context.Context, project, service, digest string) (bool, error) {
	list, err := m.cfg.Inspect.ListContainers(ctx, true)
	if err != nil {
		return false, errors.New("cannot list containers")
	}
	var ids []string
	for _, c := range list {
		if c.Labels.ComposeProject != project || c.Labels.ComposeService != service {
			continue
		}
		if strings.EqualFold(c.Labels.ComposeOneoff, "true") {
			continue
		}
		if c.ID == "" {
			continue
		}
		ids = append(ids, c.ID)
	}
	if len(ids) == 0 {
		return false, errors.New("service has no containers")
	}
	sort.Strings(ids)
	allNoCheck := true
	for _, id := range ids {
		d, err := m.cfg.Inspect.InspectContainer(ctx, id)
		if err != nil {
			return false, errors.New("cannot inspect container")
		}
		ok, noCheck := containerOK(d)
		if !ok {
			return false, errors.New("container is not healthy")
		}
		if !noCheck {
			allNoCheck = false
		}
		img, err := m.cfg.Inspect.InspectImage(ctx, d.Image)
		if err != nil {
			return false, errors.New("cannot inspect image")
		}
		if !hasDigest(img, manifestDigest(d), digest) {
			return false, errors.New("container is not running the expected digest")
		}
	}
	return allNoCheck, nil
}

func (m *Manager) runCollect(ctx context.Context, cmd Cmd) (string, error) {
	var buf bytes.Buffer
	n := 0
	tooBig := false
	cmd.Stdout = func(line string) {
		if tooBig {
			return
		}
		if n+len(line)+1 > maxConfigBytes {
			tooBig = true
			return
		}
		n += len(line) + 1
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	err := m.cfg.Runner.Run(ctx, cmd)
	if tooBig {
		return "", errors.New("compose config is too large")
	}
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(buf.String()) == "" {
		return "", errors.New("empty output")
	}
	return buf.String(), nil
}

func (m *Manager) emitUpdate(runID string, phase agentv1.UpdatePhase, detail string) string {
	detail = m.updateDetail(detail)
	if m.cfg.UpdateEmit != nil {
		m.cfg.UpdateEmit(&agentv1.UpdateEvent{
			RunId:    runID,
			Phase:    phase,
			Detail:   detail,
			AtUnixMs: m.cfg.Now().UnixMilli(),
		})
	}
	return detail
}

func (m *Manager) updateDetail(s string) string {
	head, suffix := splitVolumeNotice(s)
	head = m.redactText(head)
	if suffix == "" {
		return clipBytes(head, maxDetailBytes)
	}
	suffix = m.redactText(suffix)
	return fitDetail(head, suffix, maxDetailBytes)
}

// splitVolumeNotice keeps the anonymous-volume notice attached to a detail
// so a later clip can shorten the head and still leave the notice intact.
func splitVolumeNotice(s string) (head, suffix string) {
	const marker = "; anonymous volumes not carried over:"
	i := strings.LastIndex(s, marker)
	if i < 0 {
		return s, ""
	}
	return s[:i], s[i:]
}

func fitDetail(head, suffix string, n int) string {
	if n <= 0 {
		return ""
	}
	if suffix == "" {
		return clipBytes(head, n)
	}
	if len(suffix) >= n {
		return clipBytes(suffix, n)
	}
	return clipBytes(head, n-len(suffix)) + suffix
}

func (m *Manager) snapshotDir(runID, wd string) (string, error) {
	if !filepath.IsAbs(m.cfg.StateDir) {
		return "", errors.New("state dir is not configured")
	}
	root := filepath.Join(m.cfg.StateDir, "updates")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(root, 0o700); err != nil { //nolint:gosec // G302: a directory needs the execute bit; 0700 keeps it private
		return "", err
	}
	rootInfo, err := os.Lstat(root)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("snapshot directory is not a real directory")
	}
	stateReal, err := filepath.EvalSymlinks(m.cfg.StateDir)
	if err != nil {
		return "", err
	}
	rootReal, err := filepath.EvalSymlinks(root)
	if err != nil || !withinDir(stateReal, rootReal) {
		return "", errors.New("snapshot directory escaped the state dir")
	}
	m.removeStaleSnapshots(root, rootReal, runID)
	dir := filepath.Join(root, runID)
	if withinDir(wd, dir) || filepath.Clean(dir) == filepath.Clean(wd) {
		return "", errors.New("snapshot directory would be inside the project")
	}
	if fi, err := os.Lstat(dir); err == nil {
		if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("snapshot directory is not a real directory")
		}
		real, err := filepath.EvalSymlinks(dir)
		if err != nil || !withinDir(rootReal, real) {
			return "", errors.New("snapshot directory escaped the state dir")
		}
		if err := os.RemoveAll(dir); err != nil {
			return "", err
		}
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: a directory needs the execute bit; 0700 keeps it private
		return "", err
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || !withinDir(rootReal, real) {
		_ = os.RemoveAll(dir)
		return "", errors.New("snapshot directory escaped the state dir")
	}
	return dir, nil
}

// registerSnap marks a snapshot run id as in use. The project lock is per
// Compose project, so two updates of different projects run together and
// share StateDir/updates. A directory's mtime does not move while compose up
// --wait runs, so the age sweep must not delete a run that is still registered.
func (m *Manager) registerSnap(runID string) {
	m.snapMu.Lock()
	defer m.snapMu.Unlock()
	if m.liveSnaps == nil {
		m.liveSnaps = map[string]struct{}{}
	}
	m.liveSnaps[runID] = struct{}{}
}

func (m *Manager) unregisterSnap(runID string) {
	m.snapMu.Lock()
	defer m.snapMu.Unlock()
	delete(m.liveSnaps, runID)
}

// removeStaleSnapshots deletes sibling snapshot directories older than an hour.
// It keeps the run being created and every run registered as still in use,
// and leaves symlinks and paths that escape the state dir alone. The live-set
// check and the delete share snapMu, so a run cannot be registered between them.
// Directories left by a crashed process are not registered and still age out.
func (m *Manager) removeStaleSnapshots(root, rootReal, keep string) {
	m.snapMu.Lock()
	defer m.snapMu.Unlock()
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-snapshotMaxAge)
	for _, e := range entries {
		name := e.Name()
		if name == keep || name == "." || name == ".." || strings.ContainsRune(name, os.PathSeparator) {
			continue
		}
		if _, live := m.liveSnaps[name]; live {
			continue
		}
		path := filepath.Join(root, name)
		fi, err := os.Lstat(path)
		if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if !fi.ModTime().Before(cutoff) {
			continue
		}
		real, err := filepath.EvalSymlinks(path)
		if err != nil || !withinDir(rootReal, real) {
			continue
		}
		_ = os.RemoveAll(path)
	}
}

func removeSnapshot(stateDir, dir string) {
	if dir == "" || !filepath.IsAbs(stateDir) || !filepath.IsAbs(dir) {
		return
	}
	root := filepath.Join(stateDir, "updates")
	real, err := filepath.EvalSymlinks(dir)
	rootReal, err2 := filepath.EvalSymlinks(root)
	if err != nil || err2 != nil || !withinDir(rootReal, real) {
		return
	}
	_ = os.RemoveAll(dir)
}

func writeFile600(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the path is built from the state dir and a validated run id
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		_ = os.Remove(tmp)
		return werr
	}
	if cerr != nil {
		_ = os.Remove(tmp)
		return cerr
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Chmod(path, 0o600)
}

// imageRefLabel keeps the Compose file reference on a container that an update
// pinned to a digest, so the image check can look for the next candidate.
const (
	imageRefLabel     = "io.haetae.image-ref"
	pinnedDigestLabel = "io.haetae.pinned-digest"
)

func overrideYAML(service, image, ref string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "services:\n  %s:\n    image: %s\n    pull_policy: never\n", strconv.Quote(service), strconv.Quote(image))
	if ref != "" {
		_, digest, _ := strings.Cut(image, "@")
		fmt.Fprintf(&b, "    labels:\n      %s: %s\n      %s: %s\n", strconv.Quote(imageRefLabel), strconv.Quote(ref), strconv.Quote(pinnedDigestLabel), strconv.Quote(digest))
	}
	return []byte(b.String())
}

func splitConfigFiles(s string) ([]string, string) {
	if strings.TrimSpace(s) == "" {
		return nil, detailNotCompose
	}
	parts := strings.Split(s, ",")
	if len(parts) > maxComposeFiles {
		return nil, "too many compose files"
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, detailNotAbs
		}
		out = append(out, p)
	}
	return out, ""
}

func resolveProjectPaths(wd string, files []string) (string, []string, string) {
	if !cleanAbs(wd) {
		return "", nil, "working directory is not a clean absolute path"
	}
	wdReal, err := filepath.EvalSymlinks(wd)
	if err != nil {
		return "", nil, detailUnreadable
	}
	if !cleanAbs(wdReal) {
		return "", nil, "working directory is not a clean absolute path"
	}
	fileReals := make([]string, 0, len(files))
	for _, f := range files {
		if !cleanAbs(f) {
			return "", nil, detailNotAbs
		}
		if !withinDir(filepath.Clean(wd), f) {
			return "", nil, detailOutside
		}
		rel, err := filepath.Rel(filepath.Clean(wd), f)
		if err != nil {
			return "", nil, detailOutside
		}
		cur := wdReal
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			if part == "" || part == "." {
				continue
			}
			if part == ".." || strings.HasPrefix(part, "-") {
				return "", nil, detailOutside
			}
			cur = filepath.Join(cur, part)
			fi, err := os.Lstat(cur)
			if err != nil {
				return "", nil, detailUnreadable
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				return "", nil, detailSymlink
			}
		}
		fi, err := os.Lstat(cur)
		if err != nil || !fi.Mode().IsRegular() {
			return "", nil, detailUnreadable
		}
		fileReal, err := filepath.EvalSymlinks(f)
		if err != nil {
			return "", nil, detailUnreadable
		}
		if !withinDir(wdReal, fileReal) {
			return "", nil, detailOutside
		}
		rf, err := os.Open(fileReal)
		if err != nil {
			return "", nil, detailUnreadable
		}
		_ = rf.Close()
		fileReals = append(fileReals, fileReal)
	}
	return wdReal, fileReals, ""
}

func cleanAbs(p string) bool {
	if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return false
	}
	if strings.ContainsAny(p, "\r\n\x00") {
		return false
	}
	base := filepath.Base(p)
	return base != "." && base != ".." && !strings.HasPrefix(base, "-")
}

func withinDir(dir, file string) bool {
	dir = filepath.Clean(dir)
	file = filepath.Clean(file)
	rel, err := filepath.Rel(dir, file)
	if err != nil || rel == "." {
		return false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return !filepath.IsAbs(rel)
}

func serviceDoc(data, service string) (map[string]any, map[string]any, error) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(data), &doc); err != nil {
		return nil, nil, err
	}
	services, _ := doc["services"].(map[string]any)
	raw, ok := services[service]
	svc, _ := raw.(map[string]any)
	if !ok || svc == nil {
		return nil, nil, errors.New("service missing")
	}
	return doc, svc, nil
}

func driftReason(doc, svc map[string]any, project string, c dockerapi.ContainerDetail) string {
	if jsonBool(svc["privileged"]) != c.HostConfig.Privileged {
		return "privileged"
	}
	if hostMode(jsonString(svc["pid"])) != hostMode(c.HostConfig.PidMode) {
		return "pid"
	}
	if hostMode(jsonString(svc["ipc"])) != hostMode(c.HostConfig.IpcMode) {
		return "ipc"
	}
	// Not updated automatically yet: this service shares another container's
	// network namespace, and the target (service:db versus service:other,
	// or container:<id>) is part of the mode.
	if sharesContainerNetNS(jsonString(svc["network_mode"])) || sharesContainerNetNS(c.HostConfig.NetworkMode) {
		return "network_mode"
	}
	if networkClass(jsonString(svc["network_mode"])) != networkClass(c.HostConfig.NetworkMode) {
		return "network_mode"
	}
	if !sameSet(upperSet(jsonStrings(svc["cap_add"])), upperSet(c.HostConfig.CapAdd)) {
		return "capabilities"
	}
	if !sameSet(stringSet(jsonStrings(svc["security_opt"])), stringSet(c.HostConfig.SecurityOpt)) {
		return "security_opt"
	}
	if !sameSet(deviceSet(svc["devices"]), containerDevices(c)) {
		return "devices"
	}
	binds, reason := expectedBinds(doc, svc)
	if reason != "" {
		return reason
	}
	if !sameSet(binds, containerBinds(c)) {
		return "bind mounts"
	}
	if networkClass(jsonString(svc["network_mode"])) == "default" && !sameSet(networkSet(doc, svc, project), containerNetworks(c)) {
		return "networks"
	}
	return ""
}

func networkSet(doc, svc map[string]any, project string) map[string]struct{} {
	names := map[string]string{}
	if top, ok := doc["networks"].(map[string]any); ok {
		for k, v := range top {
			m, _ := v.(map[string]any)
			if m == nil {
				continue
			}
			if n := jsonString(m["name"]); n != "" {
				names[k] = n
			}
		}
	}
	raw, ok := svc["networks"]
	if !ok || raw == nil {
		return stringSet([]string{project + "_default"})
	}
	var keys []string
	switch n := raw.(type) {
	case map[string]any:
		for k := range n {
			keys = append(keys, k)
		}
	case []any:
		for _, item := range n {
			if s, ok := item.(string); ok {
				keys = append(keys, s)
			}
		}
	}
	out := map[string]struct{}{}
	for _, k := range keys {
		if n, ok := names[k]; ok && n != "" {
			out[n] = struct{}{}
			continue
		}
		if k == "default" {
			out[project+"_default"] = struct{}{}
			continue
		}
		out[project+"_"+k] = struct{}{}
	}
	return out
}

func containerNetworks(c dockerapi.ContainerDetail) map[string]struct{} {
	out := map[string]struct{}{}
	for name := range c.NetworkSettings.Networks {
		if name != "" {
			out[name] = struct{}{}
		}
	}
	return out
}

func expectedBinds(doc, svc map[string]any) (map[string]struct{}, string) {
	out := bindSet(svc["volumes"])
	if reason := addFileMounts(out, doc, svc, "secrets", true); reason != "" {
		return nil, reason
	}
	if reason := addFileMounts(out, doc, svc, "configs", false); reason != "" {
		return nil, reason
	}
	return out, ""
}

// addFileMounts adds bind mounts for file-backed Compose secrets or configs.
// A reference that is external, environment-backed, inline content, or otherwise
// has no file path is drift: the running container's mount cannot be known.
// A file path addBind does not record (a relative path such as db.txt) is the
// same: the new mount would be invisible to the drift check.
func addFileMounts(dst map[string]struct{}, doc, svc map[string]any, key string, secret bool) string {
	raw, exists := svc[key]
	if !exists || raw == nil {
		return ""
	}
	top, _ := doc[key].(map[string]any)
	for _, item := range asList(raw) {
		source, target, ok := composeFileRef(item)
		if !ok {
			return key
		}
		var def map[string]any
		if top != nil {
			def, _ = top[source].(map[string]any)
		}
		file, ok := composeFilePath(def)
		if !ok {
			return key
		}
		if !addBind(dst, file, composeMountTarget(target, source, secret)) {
			return key
		}
	}
	return ""
}

func composeFileRef(item any) (source, target string, ok bool) {
	switch t := item.(type) {
	case string:
		t = strings.TrimSpace(t)
		if t == "" {
			return "", "", false
		}
		return t, "", true
	case map[string]any:
		source = strings.TrimSpace(jsonString(t["source"]))
		target = strings.TrimSpace(jsonString(t["target"]))
		if source == "" {
			return "", "", false
		}
		return source, target, true
	default:
		return "", "", false
	}
}

func composeFilePath(def map[string]any) (string, bool) {
	if def == nil || jsonBool(def["external"]) {
		return "", false
	}
	if strings.TrimSpace(jsonString(def["environment"])) != "" {
		return "", false
	}
	if v, ok := def["content"]; ok && v != nil {
		return "", false
	}
	file := strings.TrimSpace(jsonString(def["file"]))
	if file == "" {
		return "", false
	}
	return file, true
}

func composeMountTarget(target, source string, secret bool) string {
	name := strings.TrimSpace(target)
	if name == "" {
		name = strings.TrimSpace(source)
	}
	if strings.HasPrefix(name, "/") {
		return name
	}
	if secret {
		return "/run/secrets/" + name
	}
	return "/" + name
}

func bindSet(v any) map[string]struct{} {
	out := map[string]struct{}{}
	for _, item := range asList(v) {
		switch t := item.(type) {
		case string:
			parseBindString(t, out)
		case map[string]any:
			parseBindMap(t, out)
		}
	}
	return out
}

func parseBindString(s string, dst map[string]struct{}) {
	s = strings.TrimSpace(s)
	if s == "" {
		return
	}
	if strings.Contains(s, "=") && !strings.HasPrefix(s, "/") && !strings.HasPrefix(s, ".") {
		var source, target, typ string
		for _, part := range strings.Split(s, ",") {
			k, v, ok := strings.Cut(part, "=")
			if !ok {
				continue
			}
			switch strings.TrimSpace(k) {
			case "type":
				typ = strings.TrimSpace(v)
			case "source":
				source = strings.TrimSpace(v)
			case "target", "destination":
				target = strings.TrimSpace(v)
			}
		}
		if typ == "bind" || strings.HasPrefix(source, "/") || strings.HasPrefix(source, ".") {
			addBind(dst, source, target)
		}
		return
	}
	parts := strings.Split(s, ":")
	if len(parts) < 2 {
		return
	}
	addBind(dst, parts[0], parts[1])
}

func parseBindMap(m map[string]any, dst map[string]struct{}) {
	typ := jsonString(m["type"])
	source := jsonString(m["source"])
	target := jsonString(m["target"])
	if target == "" {
		target = jsonString(m["destination"])
	}
	if typ == "bind" || (typ == "" && (strings.HasPrefix(source, "/") || strings.HasPrefix(source, "."))) {
		addBind(dst, source, target)
	}
}

// addBind records one bind. It reports false when it drops the mount:
// an empty path, or a source that is neither absolute nor dot-relative.
func addBind(dst map[string]struct{}, source, target string) bool {
	source = strings.TrimSpace(source)
	target = strings.TrimSpace(target)
	if source == "" || target == "" {
		return false
	}
	if !strings.HasPrefix(source, "/") && !strings.HasPrefix(source, ".") {
		return false
	}
	dst[filepath.Clean(source)+"\x00"+filepath.Clean(target)] = struct{}{}
	return true
}

func containerBinds(c dockerapi.ContainerDetail) map[string]struct{} {
	out := map[string]struct{}{}
	for _, m := range c.Mounts {
		if strings.EqualFold(m.Type, "bind") {
			addBind(out, m.Source, m.Destination)
		}
	}
	return out
}

func deviceSet(v any) map[string]struct{} {
	out := map[string]struct{}{}
	for _, item := range asList(v) {
		switch t := item.(type) {
		case string:
			parts := strings.Split(t, ":")
			host := strings.TrimSpace(parts[0])
			cont := host
			if len(parts) > 1 {
				cont = strings.TrimSpace(parts[1])
			}
			addDev(out, host, cont)
		case map[string]any:
			host := jsonString(t["source"])
			if host == "" {
				host = jsonString(t["path_on_host"])
			}
			cont := jsonString(t["target"])
			if cont == "" {
				cont = jsonString(t["path_in_container"])
			}
			addDev(out, host, cont)
		}
	}
	return out
}

func containerDevices(c dockerapi.ContainerDetail) map[string]struct{} {
	out := map[string]struct{}{}
	for _, d := range c.HostConfig.Devices {
		addDev(out, d.PathOnHost, d.PathInContainer)
	}
	return out
}

func addDev(dst map[string]struct{}, host, cont string) {
	host = strings.TrimSpace(host)
	cont = strings.TrimSpace(cont)
	if host == "" {
		return
	}
	if cont == "" {
		cont = host
	}
	dst[host+"\x00"+cont] = struct{}{}
}

func noHealthCheck(d dockerapi.ContainerDetail) bool {
	return d.State.Health == nil || d.State.Health.Status == "" || strings.EqualFold(d.State.Health.Status, "none")
}

func containerOK(d dockerapi.ContainerDetail) (ok, noCheck bool) {
	status := strings.ToLower(d.State.Status)
	if !d.State.Running && status != "running" {
		return false, false
	}
	if noHealthCheck(d) {
		return true, true
	}
	if strings.EqualFold(d.State.Health.Status, "healthy") {
		return true, false
	}
	return false, false
}

func manifestDigest(d dockerapi.ContainerDetail) string {
	if d.ImageManifest == nil {
		return ""
	}
	return d.ImageManifest.Digest
}

func hasDigest(img dockerapi.ImageDetail, manifest, want string) bool {
	if want == "" {
		return false
	}
	if manifest == want {
		return true
	}
	suf := "@" + want
	for _, d := range img.RepoDigests {
		if d == want || strings.HasSuffix(d, suf) {
			return true
		}
	}
	return false
}

func anonymousVolumes(mounts []dockerapi.MountPoint) []string {
	var out []string
	for _, m := range mounts {
		if !strings.EqualFold(m.Type, "volume") {
			continue
		}
		if m.Name != "" && !isAnonVolume(m.Name) {
			continue
		}
		label := m.Destination
		if m.Name != "" {
			if label != "" {
				label += " (" + m.Name + ")"
			} else {
				label = m.Name
			}
		}
		if label != "" {
			out = append(out, label)
		}
	}
	sort.Strings(out)
	return out
}

func isAnonVolume(name string) bool {
	if len(name) != 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

func imageRepo(ref string) (string, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" || len(ref) > 255 || strings.ContainsAny(ref, " \t\r\n'\"\\$`;|&<>") || strings.HasPrefix(ref, "-") {
		return "", false
	}
	if i := strings.LastIndex(ref, "@"); i >= 0 {
		if i == 0 || ref[i+1:] == "" {
			return "", false
		}
		ref = ref[:i]
	}
	if slash := strings.LastIndex(ref, "/"); slash >= 0 {
		if colon := strings.LastIndex(ref, ":"); colon > slash {
			if colon == len(ref)-1 {
				return "", false
			}
			ref = ref[:colon]
		}
	} else if colon := strings.LastIndex(ref, ":"); colon >= 0 {
		if colon == 0 || colon == len(ref)-1 {
			return "", false
		}
		ref = ref[:colon]
	}
	if ref == "" || strings.Contains(ref, "..") || strings.HasPrefix(ref, "-") || strings.HasSuffix(ref, "/") || strings.HasPrefix(ref, "/") {
		return "", false
	}
	host, path, _ := strings.Cut(ref, "/")
	if !validRegistryHost(host) {
		return "", false
	}
	if path != "" {
		for _, part := range strings.Split(path, "/") {
			if !validRepoPart(part) {
				return "", false
			}
		}
	}
	return ref, true
}

// validRegistryHost allows a single :port (digits only) on the registry host.
func validRegistryHost(host string) bool {
	name, port, hasPort := strings.Cut(host, ":")
	if strings.Contains(name, ":") || strings.Contains(port, ":") || !validRepoPart(name) {
		return false
	}
	if !hasPort {
		return true
	}
	if port == "" {
		return false
	}
	for _, r := range port {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func validRepoPart(p string) bool {
	if p == "" || p == "." || p == ".." || strings.HasPrefix(p, "-") {
		return false
	}
	for _, r := range p {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
		default:
			return false
		}
	}
	return true
}

func canonicalRepo(repo string) string {
	for _, p := range []string{
		"docker.io/library/",
		"index.docker.io/library/",
		"docker.io/",
		"index.docker.io/",
	} {
		if strings.HasPrefix(repo, p) {
			return strings.TrimPrefix(repo, p)
		}
	}
	return repo
}

func sameRepo(a, b string) bool {
	ar, ok := imageRepo(a)
	br, ok2 := imageRepo(b)
	return ok && ok2 && canonicalRepo(ar) == canonicalRepo(br)
}

func healthTimeout(sec uint32) uint32 {
	if sec == 0 {
		return defaultUpdateHealth
	}
	return sec
}

func bothErr(start, rb error) string {
	return "start failed: " + start.Error() + "; rollback failed: " + rb.Error()
}

func withVols(detail string, vols []string) string {
	if len(vols) == 0 {
		return detail
	}
	return detail + "; anonymous volumes not carried over: " + strings.Join(vols, ", ")
}

func clipBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func hostMode(s string) bool { return strings.EqualFold(strings.TrimSpace(s), "host") }

// sharesContainerNetNS reports a network mode that joins another container's
// network namespace (Compose service:<name> or Docker container:<id>).
func sharesContainerNetNS(mode string) bool {
	mode = strings.ToLower(strings.TrimSpace(mode))
	return strings.HasPrefix(mode, "service:") || strings.HasPrefix(mode, "container:")
}

// networkClass folds Compose and runtime network modes into host, none,
// container and default. driftReason refuses service: and container: before
// this comparison; those modes name another container's network namespace.
func networkClass(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch {
	case s == "host":
		return "host"
	case s == "none":
		return "none"
	case strings.HasPrefix(s, "service:"), strings.HasPrefix(s, "container:"):
		return "container"
	default:
		return "default"
	}
}

func jsonBool(v any) bool {
	b, ok := v.(bool)
	return ok && b
}

func jsonString(v any) string {
	s, _ := v.(string)
	return s
}

func jsonStrings(v any) []string {
	var out []string
	for _, item := range asList(v) {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func asList(v any) []any {
	switch t := v.(type) {
	case nil:
		return nil
	case []any:
		return t
	default:
		return []any{t}
	}
}

func stringSet(items []string) map[string]struct{} {
	out := make(map[string]struct{}, len(items))
	for _, s := range items {
		s = strings.TrimSpace(s)
		if s != "" {
			out[s] = struct{}{}
		}
	}
	return out
}

func upperSet(items []string) map[string]struct{} {
	out := make(map[string]struct{}, len(items))
	for _, s := range items {
		s = strings.ToUpper(strings.TrimSpace(s))
		if s != "" {
			out[s] = struct{}{}
		}
	}
	return out
}

func sameSet(a, b map[string]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}
