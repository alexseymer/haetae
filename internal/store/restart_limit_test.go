//go:build integration

package store_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/operator"
	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/store/storetest"
)

// TestInsertRestartActionWithinLimitConcurrent is the mutation check for the
// restart-limit race: more parallel calls than the limit, from the server
// role and from the organisation-scoped role together, leave at most
// MaxRestartsPerHour dispatched rows.
func TestInsertRestartActionWithinLimitConcurrent(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, err := s.CreateOrg(ctx, "limit")
	if err != nil {
		t.Fatal(err)
	}
	max := operator.MaxRestartsPerHour
	row := func(container string) store.AIAction {
		return store.AIAction{
			OrgID: org.ID, ContainerID: container, Kind: "restart_container",
			Level: "act", Origin: store.ActionOriginAPI, Outcome: store.ActionSent,
		}
	}

	for i := 0; i < max; i++ {
		_, ok, err := s.InsertRestartActionWithinLimit(ctx, org.ID, row("seq"), time.Hour, max)
		if err != nil || !ok {
			t.Fatalf("call %d: ok=%v err=%v", i, ok, err)
		}
	}
	if _, ok, err := s.InsertRestartActionWithinLimit(ctx, org.ID, row("seq"), time.Hour, max); err != nil || ok {
		t.Fatalf("over limit: ok=%v err=%v", ok, err)
	}
	n, err := s.CountRecentRestarts(ctx, org.ID, "seq", time.Now().Add(-time.Hour))
	if err != nil || n != max {
		t.Fatalf("sequential count = %d, err %v, want %d", n, err, max)
	}

	const callers = 8
	views := []*store.Store{s, s.ForOrg(org.ID)}
	var ready, done sync.WaitGroup
	ready.Add(callers)
	done.Add(callers)
	start := make(chan struct{})
	var mu sync.Mutex
	var allowedN int
	var errs []error
	for i := 0; i < callers; i++ {
		st := views[i%2]
		go func() {
			defer done.Done()
			ready.Done()
			<-start
			_, ok, err := st.InsertRestartActionWithinLimit(ctx, org.ID, row("par"), time.Hour, max)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			if ok {
				allowedN++
			}
		}()
	}
	ready.Wait()
	close(start)
	done.Wait()
	if len(errs) > 0 {
		t.Fatalf("parallel errors: %v", errs)
	}
	if allowedN > max {
		t.Fatalf("allowed %d restarts, max %d", allowedN, max)
	}
	n, err = s.CountRecentRestarts(ctx, org.ID, "par", time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if n > max || n != allowedN {
		t.Fatalf("rows %d, allowed %d, max %d", n, allowedN, max)
	}
	if _, ok, err := s.ForOrg(org.ID).InsertRestartActionWithinLimit(ctx, org.ID, row("other"), time.Hour, max); err != nil || !ok {
		t.Fatalf("other container: ok=%v err=%v", ok, err)
	}
}

// TestRestartLimitClaimSharesInsertLock checks that an approval claim and a
// new restart insert share one lock, so together they stay within the limit.
func TestRestartLimitClaimSharesInsertLock(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	org, err := s.CreateOrg(ctx, "claim-limit")
	if err != nil {
		t.Fatal(err)
	}
	user, err := s.CreateUser(ctx, org.ID, "admin@limit.test", "hash", "admin")
	if err != nil {
		t.Fatal(err)
	}
	max := operator.MaxRestartsPerHour
	const extra = 4
	ids := make([]uuid.UUID, extra)
	for i := 0; i < extra; i++ {
		row, err := s.InsertAction(ctx, store.AIAction{
			OrgID: org.ID, ContainerID: "same", Kind: "restart_container",
			Level: "suggest", Origin: store.ActionOriginProposed, Outcome: store.ActionAwaitingApproval,
		})
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = row.ID
	}

	const callers = extra * 2
	var ready, done sync.WaitGroup
	ready.Add(callers)
	done.Add(callers)
	start := make(chan struct{})
	var mu sync.Mutex
	var won int
	var errs []error
	for i := 0; i < extra; i++ {
		id := ids[i]
		go func() {
			defer done.Done()
			ready.Done()
			<-start
			_, ok, err := s.ClaimApprovedRestartWithinLimit(ctx, org.ID, id, user.ID, "same", time.Time{}, time.Hour, max)
			mu.Lock()
			defer mu.Unlock()
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				errs = append(errs, err)
				return
			}
			if err == nil && ok {
				won++
			}
		}()
		go func() {
			defer done.Done()
			ready.Done()
			<-start
			_, ok, err := s.ForOrg(org.ID).InsertRestartActionWithinLimit(ctx, org.ID, store.AIAction{
				OrgID: org.ID, ContainerID: "same", Kind: "restart_container",
				Level: "act", Origin: store.ActionOriginAPI, Outcome: store.ActionSent,
			}, time.Hour, max)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			if ok {
				won++
			}
		}()
	}
	ready.Wait()
	close(start)
	done.Wait()
	if len(errs) > 0 {
		t.Fatalf("errors: %v", errs)
	}
	if won > max {
		t.Fatalf("won %d, max %d", won, max)
	}
	n, err := s.CountRecentRestarts(ctx, org.ID, "same", time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if n > max || n != won {
		t.Fatalf("rows %d, won %d, max %d", n, won, max)
	}
}
