package dockerallow

import (
	"net/http"
	"testing"
)

func TestObserveProfileIsReadOnly(t *testing.T) {
	for _, r := range Observe.Rules {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			t.Errorf("observe rule %s %s is not read-only", r.Method, r.Path)
		}
	}
	for _, a := range Agent.Rules {
		if a.Method != http.MethodGet {
			continue
		}
		found := false
		for _, o := range Observe.Rules {
			if o.Method == a.Method && o.Path == a.Path {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("observe lacks agent GET rule %s %s", a.Method, a.Path)
		}
	}
	if Observe.Name != NameObserve {
		t.Errorf("observe name = %q, want %q", Observe.Name, NameObserve)
	}
	if Observe.ExactAPIVersion != Agent.ExactAPIVersion {
		t.Errorf("observe API version = %q, want %q", Observe.ExactAPIVersion, Agent.ExactAPIVersion)
	}
}
