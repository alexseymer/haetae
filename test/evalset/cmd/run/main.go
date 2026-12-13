// Command run executes the Digest evaluation set.
//
// Without HAETAE_PROVIDER_BASE_URL / HAETAE_PROVIDER_MODEL / HAETAE_PROVIDER_KEY
// it uses the fake provider (deterministic, for CI). With those set it calls a
// real OpenAI-compatible endpoint. The key is never printed.
//
//	make eval-digests
//	go run ./test/evalset/cmd/run -cases test/evalset/cases
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/alexseymer/haetae/test/evalset"
)

func main() {
	casesDir := flag.String("cases", "", "directory of case JSON files (default: test/evalset/cases next to the module root)")
	flag.Parse()

	dir := *casesDir
	if dir == "" {
		root, err := moduleRoot()
		if err != nil {
			fatal(err)
		}
		dir = filepath.Join(root, "test", "evalset", "cases")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	rep, err := evalset.Run(ctx, evalset.RunOptions{CasesDir: dir, PreferLive: true})
	if err != nil {
		fatal(err)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		fatal(err)
	}
	if !rep.Pass {
		os.Exit(1)
	}
}

func moduleRoot() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	dir := wd
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found from %s", wd)
		}
		dir = parent
	}
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "eval-digests: %v\n", err)
	os.Exit(2)
}
