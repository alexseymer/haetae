//go:build integration

package api

import (
	"net/http"
	"testing"
)

func TestStorageSettingsAdminOnly(t *testing.T) {
	e := newEnv(t)
	_, admin := e.addOrgWithUser("storage-api", "admin@storage.test", "admin")
	_, member := e.addOrgWithUser("storage-api-member", "member@storage.test", "member")

	var got struct {
		DatabaseBytes int64 `json:"databaseBytes"`
		Tables        []struct {
			Name  string `json:"name"`
			Bytes int64  `json:"bytes"`
		} `json:"tables"`
	}
	if status := admin.get("/api/settings/storage", &got); status != http.StatusOK {
		t.Fatalf("admin GET /api/settings/storage = %d, want 200", status)
	}
	if got.DatabaseBytes <= 0 || len(got.Tables) == 0 || len(got.Tables) > 10 {
		t.Fatalf("unexpected storage body: %+v", got)
	}

	if status := member.get("/api/settings/storage", nil); status != http.StatusForbidden {
		t.Fatalf("member GET /api/settings/storage = %d, want 403", status)
	}
}
