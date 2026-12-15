package syftsource

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// An inherited DOCKER_HOST must not win over the socket passed to Catalog.
// Both listeners are fakes, so the test never dials the host's Docker daemon.
// The previous DOCKER_HOST is restored when Catalog returns.
func TestCatalogConfiguredSocketWinsOverInheritedDockerHost(t *testing.T) {
	dir := t.TempDir()
	inheritedPath := filepath.Join(dir, "inherited.sock")
	configuredPath := filepath.Join(dir, "configured.sock")
	var inheritedHits, configuredHits atomic.Int32
	closeInherited := countAccepts(t, inheritedPath, &inheritedHits)
	closeConfigured := countAccepts(t, configuredPath, &configuredHits)
	t.Cleanup(closeInherited)
	t.Cleanup(closeConfigured)

	inheritedHost := "unix://" + inheritedPath
	t.Setenv("DOCKER_HOST", inheritedHost)
	t.Setenv("DOCKER_CONTEXT", "")
	t.Setenv("DOCKER_CONFIG", "")
	t.Setenv("DOCKER_TLS_VERIFY", "")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := Catalog(ctx, SourceDocker, "alpine:3.20", configuredPath, t.TempDir())
	if err == nil {
		t.Fatal("fake engine must not produce a catalog")
	}
	if got := os.Getenv("DOCKER_HOST"); got != inheritedHost {
		t.Fatalf("DOCKER_HOST = %q, want restored %q", got, inheritedHost)
	}
	if configuredHits.Load() == 0 {
		t.Fatal("configured socket was not dialled")
	}
	if n := inheritedHits.Load(); n != 0 {
		t.Fatalf("inherited DOCKER_HOST was dialled %d times", n)
	}
}

func countAccepts(t *testing.T, path string, hits *atomic.Int32) func() {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			hits.Add(1)
			_ = c.Close()
		}
	}()
	return func() { _ = ln.Close() }
}
