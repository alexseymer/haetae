package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alexseymer/haetae/internal/agent/dockerapi"
	dr "github.com/alexseymer/haetae/internal/agent/doctor"
)

// fakeDockerSocket serves GET /containers/json and GET /containers/{id}/json
// from a temp dir Unix socket and returns its path.
func fakeDockerSocket(t *testing.T) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/"+dockerapi.APIVersion+"/containers/json", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected method %s", r.Method)
		}
		_, _ = w.Write([]byte(`[{"Id":"abc123def456","Names":["/web"],"State":"running"}]`))
	})
	mux.HandleFunc("/"+dockerapi.APIVersion+"/containers/abc123def456/json", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected method %s", r.Method)
		}
		_, _ = w.Write([]byte(`{
			"Id": "abc123def456",
			"Name": "/web",
			"RestartCount": 0,
			"State": {"Status": "running", "Running": true, "ExitCode": 0},
			"Config": {"User": "", "Env": ["DB_PASSWORD=hunter2"]},
			"HostConfig": {"Privileged": false, "NetworkMode": "bridge"},
			"NetworkSettings": {"Ports": {"5432/tcp": [{"HostIp": "0.0.0.0", "HostPort": "5432"}]}}
		}`))
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return sock
}

func TestDoctorNoDocker(t *testing.T) {
	var out, errb bytes.Buffer
	sock := filepath.Join(t.TempDir(), "missing.sock")
	code := doctor([]string{"--docker-socket", sock}, &out, &errb)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2; stderr=%q", code, errb.String())
	}
	if !strings.Contains(out.String(), "could not check Docker") {
		t.Fatalf("stdout does not say Docker could not be checked:\n%s", out.String())
	}
}

func TestDoctorJSONShape(t *testing.T) {
	var out, errb bytes.Buffer
	sock := filepath.Join(t.TempDir(), "missing.sock")
	code := doctor([]string{"--json", "--docker-socket", sock}, &out, &errb)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	var r dr.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatalf("output is not a doctor report: %v\n%s", err, out.String())
	}
	if r.Version != 1 {
		t.Fatalf("version = %d, want 1", r.Version)
	}
	want := []string{"disk", "memory", "containers_stopped", "containers_restarting", "misconfig", "healthcheck", "reboot", "findings"}
	var got []string
	for _, c := range r.Checks {
		got = append(got, c.ID)
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("check IDs = %v, want %v", got, want)
	}
}

func TestDoctorFakeDocker(t *testing.T) {
	var out, errb bytes.Buffer
	code := doctor([]string{"--docker-socket", fakeDockerSocket(t)}, &out, &errb)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1; stdout=%s stderr=%s", code, out.String(), errb.String())
	}
	text := out.String()
	for _, want := range []string{"web: no healthcheck", "web: root_user: user=root", "web: published_port: 0.0.0.0:5432/tcp"} {
		if !strings.Contains(text, want) {
			t.Errorf("stdout lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "hunter2") || strings.Contains(text, "DB_PASSWORD") {
		t.Fatalf("container environment leaked into stdout:\n%s", text)
	}
}

func TestDoctorBadFlag(t *testing.T) {
	var out, errb bytes.Buffer
	if code := doctor([]string{"--nope"}, &out, &errb); code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
}
