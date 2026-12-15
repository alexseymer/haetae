//go:build integration

package store_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/store/storetest"
)

func containerFixture(t *testing.T) (*store.Store, store.Org, store.Host) {
	t.Helper()
	s := storetest.New(t)
	ctx := context.Background()
	org, err := s.CreateOrg(ctx, "containers")
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := s.CreateEnrollmentToken(ctx, org.ID, "containers-host", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h, err := s.EnrollHost(ctx, tok, store.HostInfo{}, func(uuid.UUID) (string, error) { return "serial-containers", nil })
	if err != nil {
		t.Fatal(err)
	}
	return s, org, h
}

func manyContainers(n int) []store.Container {
	cs := make([]store.Container, 0, n)
	for i := range n {
		cs = append(cs, store.Container{
			ContainerID: fmt.Sprintf("cid-%04d", i),
			Name:        fmt.Sprintf("app-%04d", i),
			Stack:       "bulk",
			Service:     fmt.Sprintf("svc-%d", i%7),
			Image:       "nginx",
			State:       "running",
			Status:      "Up 1 minute",
			Health:      "healthy",
			Ports:       []store.Port{{IP: "0.0.0.0", Private: 80, Public: uint16(10000 + i), Proto: "tcp"}},
		})
	}
	return cs
}

func TestReplaceContainersBatchesManyContainers(t *testing.T) {
	s, org, host := containerFixture(t)
	ctx := context.Background()

	cs := manyContainers(200)
	if err := s.ReplaceContainers(ctx, org.ID, host.ID, cs, true); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListContainers(ctx, org.ID, host.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 200 {
		t.Fatalf("after first snapshot: %d containers listed, want 200", len(got))
	}
	seen := make(map[string]store.Container, len(got))
	for _, c := range got {
		seen[c.ContainerID] = c
	}
	for _, want := range cs {
		c, ok := seen[want.ContainerID]
		if !ok {
			t.Fatalf("container %s missing after first snapshot", want.ContainerID)
		}
		if c.Name != want.Name || len(c.Ports) != 1 || c.Ports[0].Public != want.Ports[0].Public {
			t.Fatalf("container %s stored as %+v, want name %q and port %+v", want.ContainerID, c, want.Name, want.Ports)
		}
	}

	// A second snapshot without the last container marks exactly that one removed.
	if err := s.ReplaceContainers(ctx, org.ID, host.ID, cs[:199], true); err != nil {
		t.Fatal(err)
	}
	got, err = s.ListContainers(ctx, org.ID, host.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 199 {
		t.Fatalf("after second snapshot: %d containers listed, want 199", len(got))
	}
	for _, c := range got {
		if c.ContainerID == cs[199].ContainerID {
			t.Fatalf("container %s listed after it left the snapshot", c.ContainerID)
		}
	}
}
