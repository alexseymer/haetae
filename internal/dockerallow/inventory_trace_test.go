package dockerallow

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type tracedCall struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

func loadTrace(t *testing.T, name string) []tracedCall {
	t.Helper()
	path := filepath.Join("testdata", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if len(data) == 0 {
		t.Fatalf("%s is empty", path)
	}
	var calls []tracedCall
	if err := json.Unmarshal(data, &calls); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if len(calls) == 0 {
		t.Fatalf("%s has zero calls (vacuous fixture)", path)
	}
	return calls
}

func TestInventoryProfileCoversTrace(t *testing.T) {
	calls := loadTrace(t, "inventory_trace.json")
	for _, c := range calls {
		if _, ok := Match(Inventory, c.Method, "/v1.45"+c.Path); !ok {
			if _, ok2 := Match(Inventory, c.Method, c.Path); !ok2 {
				t.Errorf("inventory profile missing traced call %s %s", c.Method, c.Path)
			}
		}
	}
}

func TestInventoryProfileRefusesOutside(t *testing.T) {
	outside := []struct{ method, path string }{
		{"GET", "/containers/json"},
		{"POST", "/containers/create"},
		{"DELETE", "/containers/abcdef123456"},
		{"POST", "/images/create"},
		{"GET", "/events"},
		{"POST", "/build"},
		{"DELETE", "/volumes/x"},
		{"POST", "/containers/prune"},
	}
	for _, tc := range outside {
		if _, ok := Match(Inventory, tc.method, tc.path); ok {
			t.Errorf("inventory allowed out-of-profile %s %s", tc.method, tc.path)
		}
	}
}
