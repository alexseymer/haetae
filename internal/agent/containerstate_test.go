package agent

import (
	"testing"

	"github.com/alexseymer/haetae/internal/agent/dockerapi"
)

// An update pins the container to repo@digest. The inventory must keep naming
// the Compose file reference, or every update shows up as an image_ref change.
func TestContainerStateNamesTheComposeRefAfterAnUpdate(t *testing.T) {
	const d = "sha256:" + "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
	updated := dockerapi.ContainerSummary{
		ID: "c1", Names: []string{"/web"}, Image: "reg.example/app@" + d,
		Labels: dockerapi.Labels{HaetaeImageRef: "reg.example/app:1", HaetaePinnedDigest: d},
	}
	if got := containerState(updated).GetImage(); got != "reg.example/app:1" {
		t.Errorf("updated container reported as %q", got)
	}
	// A pin the user wrote, or a label that came from an image, stays as it is.
	userPin := dockerapi.ContainerSummary{
		ID: "c2", Image: "reg.example/app@" + d,
		Labels: dockerapi.Labels{HaetaeImageRef: "reg.example/app:1"},
	}
	if got := containerState(userPin).GetImage(); got != "reg.example/app@"+d {
		t.Errorf("user pin reported as %q", got)
	}
	plain := dockerapi.ContainerSummary{ID: "c3", Image: "reg.example/app:1"}
	if got := containerState(plain).GetImage(); got != "reg.example/app:1" {
		t.Errorf("plain tag reported as %q", got)
	}
	for name, l := range map[string]dockerapi.Labels{
		"pin of another image": {HaetaeImageRef: "reg.example/app:1", HaetaePinnedDigest: "sha256:bbbb"},
		"other repository":     {HaetaeImageRef: "reg.example/other:1", HaetaePinnedDigest: d},
	} {
		c := dockerapi.ContainerSummary{ID: "c4", Image: "reg.example/app@" + d, Labels: l}
		if got := containerState(c).GetImage(); got != "reg.example/app@"+d {
			t.Errorf("%s reported as %q", name, got)
		}
	}
}
