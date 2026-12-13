package dockerallow

import (
	"net/http"
	"testing"
)

// inventoryTrace is the method+path list captured by running haetae-inventory
// against alpine:3.20 through a recording unix-socket proxy that forwarded to
// the real Docker daemon (2026-12-13). Paths are stripped of /v1.N.
var inventoryTrace = []struct {
	Method string
	Path   string
}{
	{http.MethodHead, "/_ping"},
	{http.MethodGet, "/images/alpine:3.20/json"},
	{http.MethodGet, "/images/get"},
}

func TestInventoryProfileCoversTrace(t *testing.T) {
	for _, c := range inventoryTrace {
		if _, ok := Match(Inventory, c.Method, "/v1.45"+c.Path); !ok {
			// /_ping is unversioned in the trace.
			if _, ok2 := Match(Inventory, c.Method, c.Path); !ok2 {
				t.Errorf("inventory profile missing traced call %s %s", c.Method, c.Path)
			}
		}
	}
}

func TestInventoryProfileRefusesOutside(t *testing.T) {
	outside := []struct{ method, path string }{
		{http.MethodGet, "/containers/json"},
		{http.MethodPost, "/containers/create"},
		{http.MethodDelete, "/containers/abcdef123456"},
		{http.MethodPost, "/images/create"},
		{http.MethodGet, "/events"},
		{http.MethodPost, "/build"},
		{http.MethodDelete, "/volumes/x"},
		{http.MethodPost, "/containers/prune"},
	}
	for _, tc := range outside {
		if _, ok := Match(Inventory, tc.method, tc.path); ok {
			t.Errorf("inventory allowed out-of-profile %s %s", tc.method, tc.path)
		}
	}
}
