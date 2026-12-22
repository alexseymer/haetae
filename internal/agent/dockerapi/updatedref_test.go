package dockerapi

import "testing"

func TestSameRepoRefDockerHubSpellings(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"nginx:1", "docker.io/library/nginx@sha256:aa", true},
		{"library/nginx:1", "index.docker.io/library/nginx@sha256:aa", true},
		{"nginx:1", "nginx2@sha256:aa", false},
		{"ghcr.io/a/b:1", "ghcr.io/a/b@sha256:aa", true},
		{"ghcr.io/a/b:1", "ghcr.io/a/c@sha256:aa", false},
		{"localhost:5000/demo:1", "localhost:5000/demo@sha256:aa", true},
		{"localhost:5000/demo", "localhost:5000/demo@sha256:aa", true},
		{"nginx:1", "registry-1.docker.io/library/nginx@sha256:aa", true},
		{"127.0.0.1:5000/demo:1", "localhost:5000/demo@sha256:aa", false},
	} {
		if got := SameRepoRef(tc.a, tc.b); got != tc.want {
			t.Errorf("SameRepoRef(%q, %q) = %v", tc.a, tc.b, got)
		}
	}
}

func TestUpdatedRefNeedsMatchingPin(t *testing.T) {
	const d = "sha256:aaaa"
	mk := func(image, ref, pin string) ContainerSummary {
		return ContainerSummary{Image: image, Labels: Labels{HaetaeImageRef: ref, HaetaePinnedDigest: pin}}
	}
	if got, ok := mk("reg/app@"+d, "reg/app:1", d).UpdatedRef(); !ok || got != "reg/app:1" {
		t.Errorf("updated container: %q %v", got, ok)
	}
	for name, c := range map[string]ContainerSummary{
		"plain tag":           mk("reg/app:1", "reg/app:1", d),
		"no label":            mk("reg/app@"+d, "", d),
		"other repository":    mk("reg/app@"+d, "reg/other:1", d),
		"label is a pin":      mk("reg/app@"+d, "reg/app@"+d, d),
		"label from an image": mk("reg/app@"+d, "reg/app:1", ""),
		"pin of another":      mk("reg/app@"+d, "reg/app:1", "sha256:bbbb"),
	} {
		if got, ok := c.UpdatedRef(); ok {
			t.Errorf("%s: trusted %q", name, got)
		}
	}
}
