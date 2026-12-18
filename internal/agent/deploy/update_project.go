package deploy

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// What a real Docker run showed: `docker compose up -f <snapshot> -f <override>`
// writes the agent's own files into the com.docker.compose.project.config_files
// label of the container it creates, and the agent removes them when the update
// ends. The next update of that service then read a label that names no
// project file and was refused: a service could be updated once.
//
// Before its first change to a project the agent records the Compose files it
// validated (from the labels of a container that a person deployed). When the
// labels name only the agent's own snapshot files, that record stands in for
// them. The record is as trusted as the labels were on that first run, and it is
// checked again like the labels on every run; if it is missing or belongs to
// another directory the update is refused, never guessed.

const (
	projectRecordDir   = "update-projects"
	maxProjectRecord   = 64 << 10
	detailFilesUnknown = "compose files unknown after an earlier update"
)

type projectRecord struct {
	WorkingDir  string   `json:"working_dir"`
	ConfigFiles []string `json:"config_files"`
}

// ownSnapshotFiles reports whether every path lies in the agent's own snapshot
// area, which is where the files of an update live.
func (m *Manager) ownSnapshotFiles(files []string) bool {
	if len(files) == 0 || !filepath.IsAbs(m.cfg.StateDir) {
		return false
	}
	root := filepath.Join(m.cfg.StateDir, "updates") + string(filepath.Separator)
	for _, f := range files {
		if !strings.HasPrefix(filepath.Clean(f), root) {
			return false
		}
	}
	return true
}

// projectRecordPath is the record of one project. The project name has passed
// deployspec.ProjectName, so it is a safe file name.
func (m *Manager) projectRecordPath(project string) string {
	return filepath.Join(m.cfg.StateDir, projectRecordDir, project+".json")
}

func (m *Manager) loadProjectRecord(project string) (projectRecord, error) {
	f, err := os.Open(m.projectRecordPath(project))
	if err != nil {
		return projectRecord{}, err
	}
	defer func() { _ = f.Close() }()
	var rec projectRecord
	dec := json.NewDecoder(&limitedReader{r: f, n: maxProjectRecord})
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return projectRecord{}, err
	}
	if rec.WorkingDir == "" || len(rec.ConfigFiles) == 0 || len(rec.ConfigFiles) > maxComposeFiles {
		return projectRecord{}, errors.New("project record is incomplete")
	}
	return rec, nil
}

func (m *Manager) saveProjectRecord(project string, rec projectRecord) error {
	dir := filepath.Join(m.cfg.StateDir, projectRecordDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: a directory needs the execute bit; 0700 keeps it private
		return err
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	// A temporary file with its own name, so one left behind by a crash cannot
	// block every later save, then an atomic rename onto the record.
	tmp, err := os.CreateTemp(dir, project+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	if err := errors.Join(werr, cerr, os.Chmod(tmpName, 0o600)); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, m.projectRecordPath(project)); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// limitedReader returns at most n bytes and then an error, so a record that
// grew without bound is not read into memory.
type limitedReader struct {
	r interface{ Read([]byte) (int, error) }
	n int
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, errors.New("project record is too large")
	}
	if len(p) > l.n {
		p = p[:l.n]
	}
	k, err := l.r.Read(p)
	l.n -= k
	return k, err
}
