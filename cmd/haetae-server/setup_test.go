//go:build integration

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alexseymer/haetae/internal/api"
	"github.com/alexseymer/haetae/internal/auth"
	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/store/storetest"
)

// setupEnv points the command at a fresh test database and a temporary data
// directory. The store the command opens is a separate connection, so the
// command closing it does not affect the test's own handle.
func setupEnv(t *testing.T) (*store.Store, string) {
	t.Helper()
	auth.UseCheapHashingInTests()
	st, url := storetest.NewWithURL(t)
	dataDir := t.TempDir()
	t.Setenv("HAETAE_DATABASE_URL", url)
	t.Setenv("HAETAE_DATA_DIR", dataDir)
	orig := openStoreForSetup
	t.Cleanup(func() { openStoreForSetup = orig })
	openStoreForSetup = func(ctx context.Context, databaseURL string) (*store.Store, error) {
		return store.Open(ctx, databaseURL)
	}
	return st, dataDir
}

func runSetup(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = setup(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestSetupCreatesFirstAdministratorOnce(t *testing.T) {
	st, dataDir := setupEnv(t)
	codeFile := filepath.Join(dataDir, "setup-code")
	if err := os.WriteFile(codeFile, []byte("code\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := runSetup("--org", "Acme", "--email", "Admin@Example.com")
	if code != 0 {
		t.Fatalf("first run exit = %d, stderr %q", code, errOut)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 ||
		lines[0] != "Organisation: Acme" ||
		lines[1] != "Administrator: admin@example.com" ||
		!strings.HasPrefix(lines[2], "Password (shown once): ") {
		t.Fatalf("stdout = %q", out)
	}
	password := strings.TrimPrefix(lines[2], "Password (shown once): ")

	u, err := st.UserByEmail(context.Background(), "admin@example.com")
	if err != nil {
		t.Fatalf("administrator not stored: %v", err)
	}
	if u.Role != "admin" {
		t.Fatalf("role = %q, want admin", u.Role)
	}
	if ok, err := auth.VerifyPassword(password, u.PasswordHash); err != nil || !ok {
		t.Fatalf("printed password does not sign in: ok=%v err=%v", ok, err)
	}
	if _, err := os.Stat(codeFile); !os.IsNotExist(err) {
		t.Fatalf("setup-code file still present: %v", err)
	}

	code, out, errOut = runSetup("--org", "Other", "--email", "second@example.com")
	if code != 3 {
		t.Fatalf("second run exit = %d, want 3", code)
	}
	if out != "" || errOut != "setup is already done; nothing changed\n" {
		t.Fatalf("second run output stdout=%q stderr=%q", out, errOut)
	}
	org, err := st.DefaultOrg(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	users, err := st.ListUsers(context.Background(), org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || users[0].Email != "admin@example.com" {
		t.Fatalf("users after second run = %+v, want only the first administrator", users)
	}
}

func TestSetupRejectsBadArguments(t *testing.T) {
	orig := openStoreForSetup
	t.Cleanup(func() { openStoreForSetup = orig })
	openStoreForSetup = func(context.Context, string) (*store.Store, error) {
		t.Fatal("store opened for invalid arguments")
		return nil, nil
	}

	long := strings.Repeat("o", api.MaxOrgNameLen+1)
	tests := map[string][]string{
		"missing org":       {"--email", "admin@example.com"},
		"blank org":         {"--org", "  ", "--email", "admin@example.com"},
		"org too long":      {"--org", long, "--email", "admin@example.com"},
		"missing email":     {"--org", "Acme"},
		"invalid email":     {"--org", "Acme", "--email", "Alice <alice@example.com>"},
		"unknown extra arg": {"--org", "Acme", "--email", "admin@example.com", "extra"},
	}
	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			if code, _, errOut := runSetup(args...); code != 2 || errOut == "" {
				t.Fatalf("exit = %d, stderr %q; want exit 2 with a message", code, errOut)
			}
		})
	}
}

// The command accepts the organisation name length the API accepts, and no more.
func TestSetupOrgNameLimitMatchesAPI(t *testing.T) {
	setupEnv(t)
	if code, _, _ := runSetup("--org", strings.Repeat("o", api.MaxOrgNameLen+1), "--email", "admin@example.com"); code != 2 {
		t.Fatalf("name of %d bytes: exit = %d, want 2", api.MaxOrgNameLen+1, code)
	}
	if code, _, errOut := runSetup("--org", strings.Repeat("o", api.MaxOrgNameLen), "--email", "admin@example.com"); code != 0 {
		t.Fatalf("name of %d bytes: exit = %d, stderr %q", api.MaxOrgNameLen, code, errOut)
	}
}
