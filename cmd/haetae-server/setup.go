package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/alexseymer/haetae/internal/api"
	"github.com/alexseymer/haetae/internal/auth"
	"github.com/alexseymer/haetae/internal/emailaddr"
	"github.com/alexseymer/haetae/internal/store"
)

// Exit codes of "haetae-server setup".
const (
	setupOK       = 0
	setupUsage    = 2
	setupDone     = 3 // setup was already done; nothing changed
	setupFailure  = 1
	setupPassSize = 24 // bytes of randomness in the generated password
)

// openStoreForSetup connects to the database. Tests replace it with a store
// on a test database.
var openStoreForSetup = func(ctx context.Context, databaseURL string) (*store.Store, error) {
	return openStore(ctx, databaseURL, slog.Default())
}

// setup creates the organisation and the first administrator, the same way
// the web setup does, and prints a generated password once on stdout. It
// returns the process exit code.
func setup(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	orgName := fs.String("org", "", "name of the organisation to create")
	email := fs.String("email", "", "email address of the first administrator")
	if err := fs.Parse(args); err != nil {
		return setupUsage
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "setup takes only --org and --email")
		return setupUsage
	}
	if strings.TrimSpace(*orgName) == "" {
		_, _ = fmt.Fprintln(stderr, "--org is required")
		return setupUsage
	}
	if len(*orgName) > api.MaxOrgNameLen {
		_, _ = fmt.Fprintf(stderr, "organisation name is too long (max %d characters)\n", api.MaxOrgNameLen)
		return setupUsage
	}
	addr, ok := emailaddr.Normalize(*email)
	if !ok {
		_, _ = fmt.Fprintln(stderr, "--email must be one valid email address")
		return setupUsage
	}

	cfg, err := loadConfig()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return setupFailure
	}
	st, err := openStoreForSetup(ctx, cfg.databaseURL)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return setupFailure
	}
	defer st.Close()

	required, err := st.SetupRequired(ctx)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return setupFailure
	}
	if !required {
		_, _ = fmt.Fprintln(stderr, "setup is already done; nothing changed")
		return setupDone
	}

	buf := make([]byte, setupPassSize)
	if _, err := rand.Read(buf); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return setupFailure
	}
	password := base64.RawURLEncoding.EncodeToString(buf)
	hash, err := auth.HashPassword(password)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return setupFailure
	}
	u, org, err := st.SetupFirstUser(ctx, *orgName, addr, hash)
	if errors.Is(err, store.ErrAlreadySetUp) {
		_, _ = fmt.Fprintln(stderr, "setup is already done; nothing changed")
		return setupDone
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return setupFailure
	}

	// The web setup code is single use; remove the file that holds it.
	if err := os.Remove(filepath.Join(cfg.dataDir, "setup-code")); err != nil && !os.IsNotExist(err) {
		_, _ = fmt.Fprintln(stderr, "remove setup code:", err)
	}

	_, _ = fmt.Fprintf(stdout, "Organisation: %s\nAdministrator: %s\nPassword (shown once): %s\n", org.Name, u.Email, password)
	return setupOK
}
