package dockerallow

import (
	"net/http"
	"testing"
)

func TestDeployProfileCoversComposeRecreateTrace(t *testing.T) {
	calls := loadTrace(t, "compose_recreate_trace.json")
	for _, c := range calls {
		if _, ok := Match(Deploy, c.Method, "/v1.45"+c.Path); !ok {
			if _, ok2 := Match(Deploy, c.Method, c.Path); !ok2 {
				t.Errorf("deploy profile missing compose recreate call %s %s", c.Method, c.Path)
			}
		}
	}
}

func TestDeployProfileCoversDockerBuildTrace(t *testing.T) {
	calls := loadTrace(t, "docker_build_trace.json")
	for _, c := range calls {
		if _, ok := Match(Deploy, c.Method, "/v1.45"+c.Path); !ok {
			if _, ok2 := Match(Deploy, c.Method, c.Path); !ok2 {
				t.Errorf("deploy profile missing docker build call %s %s", c.Method, c.Path)
			}
		}
	}
}

func TestDeployProfileCoversDockerPullTrace(t *testing.T) {
	calls := loadTrace(t, "docker_pull_trace.json")
	for _, c := range calls {
		if _, ok := Match(Deploy, c.Method, "/v1.45"+c.Path); !ok {
			if _, ok2 := Match(Deploy, c.Method, c.Path); !ok2 {
				t.Errorf("deploy profile missing docker pull call %s %s", c.Method, c.Path)
			}
		}
	}
}

func TestDeployRenamePresent(t *testing.T) {
	if _, ok := Match(Deploy, http.MethodPost, "/v1.45/containers/abcdef123456/rename"); !ok {
		t.Fatal("POST /containers/{id}/rename missing from deploy profile")
	}
}
