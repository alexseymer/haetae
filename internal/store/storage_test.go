//go:build integration

package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/store/storetest"
)

func TestStorageStatsReportsDatabaseAndTopTables(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := s.EnsurePartitions(ctx, now); err != nil {
		t.Fatal(err)
	}
	org, host := seedBriefingOrg(t, s, "storage")

	got, err := s.StorageStats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.DatabaseBytes <= 0 {
		t.Errorf("DatabaseBytes = %d, want > 0", got.DatabaseBytes)
	}
	if len(got.Tables) == 0 || len(got.Tables) > 10 {
		t.Fatalf("got %d tables, want 1 to 10", len(got.Tables))
	}
	for i := 1; i < len(got.Tables); i++ {
		if got.Tables[i-1].Bytes < got.Tables[i].Bytes {
			t.Errorf("tables not largest first: %+v", got.Tables)
		}
	}

	// Enough metric rows that host_metrics is the largest table, so its
	// partitions must show up summed under the parent and nowhere else.
	ms := make([]store.HostMetric, 0, 20000)
	for i := 0; i < 20000; i++ {
		ms = append(ms, store.HostMetric{
			TS: now.Add(-time.Duration(i) * time.Second), CPUPct: 1.5, Load1: 0.5,
			MemTotal: 1 << 30, MemAvail: 1 << 29, DiskTotal: 1 << 40, DiskUsed: 1 << 39,
			NetRxBps: 10, NetTxBps: 20,
		})
	}
	if err := s.InsertHostMetrics(ctx, org.ID, host.ID, ms); err != nil {
		t.Fatal(err)
	}

	got, err = s.StorageStats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var parentBytes int64
	for _, tb := range got.Tables {
		if strings.HasPrefix(tb.Name, "host_metrics_p") {
			t.Errorf("partition %q listed on its own, want it counted under host_metrics", tb.Name)
		}
		if tb.Name == "host_metrics" {
			parentBytes = tb.Bytes
		}
	}
	if parentBytes == 0 {
		t.Fatalf("host_metrics missing from top tables: %+v", got.Tables)
	}
	var want int64
	if err := s.Pool().QueryRow(ctx, `
		SELECT sum(pg_total_relation_size(i.inhrelid))::bigint + pg_total_relation_size('host_metrics'::regclass)
		FROM pg_inherits i WHERE i.inhparent = 'host_metrics'::regclass`).Scan(&want); err != nil {
		t.Fatal(err)
	}
	if parentBytes != want {
		t.Errorf("host_metrics = %d bytes, want %d (parent plus partitions)", parentBytes, want)
	}
}
