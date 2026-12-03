package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/twobip/BlipDNS/internal/control"
)

func TestQueryLogStoreRoundtrip(t *testing.T) {
	store, err := NewQueryLogStore(filepath.Join(t.TempDir(), "querylog.db"))
	if err != nil {
		t.Fatalf("NewQueryLogStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now()
	want := QueryLogEntry{
		Timestamp:  now,
		Instance:   "a",
		Client:     "1.2.3.4",
		Domain:     "example.com",
		Action:     "PASS",
		IPs:        []string{"9.9.9.9", "::1"},
		DurationUs: 420,
		Cached:     true,
		DNSSEC:     true,
	}
	if err := store.Insert(ctx, want); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	entries, err := store.Query(ctx, "", "", "", "", "", time.Time{}, 0, 100)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("Query returned %d entries, want 1", len(entries))
	}
	got := entries[0]
	if got.Domain != want.Domain || got.DurationUs != want.DurationUs || !got.Cached || !got.DNSSEC {
		t.Errorf("roundtrip mismatch: duration_us=%d cached=%v dnssec=%v, want %d/%v/%v", got.DurationUs, got.Cached, got.DNSSEC, want.DurationUs, want.Cached, want.DNSSEC)
	}
	if len(got.IPs) != 2 || got.IPs[0] != "9.9.9.9" || got.IPs[1] != "::1" {
		t.Errorf("roundtrip IPs = %v, want [9.9.9.9 ::1]", got.IPs)
	}

	// A block entry with no timing info must round-trip with zero values.
	if err := store.Insert(ctx, QueryLogEntry{Timestamp: now.Add(time.Second), Instance: "a", Client: "1.2.3.4", Domain: "ads.test", Action: "BLOCK"}); err != nil {
		t.Fatalf("Insert block: %v", err)
	}
	entries, err = store.Query(ctx, "", "", "", "", "", time.Time{}, 0, 100)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("Query returned %d entries, want 2", len(entries))
	}
}

func TestQueryLogStoreMaintenance(t *testing.T) {
	store, err := NewQueryLogStore(filepath.Join(t.TempDir(), "querylog.db"))
	if err != nil {
		t.Fatalf("NewQueryLogStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now()
	for i := 0; i < 5; i++ {
		if err := store.Insert(ctx, QueryLogEntry{
			Timestamp: now.Add(time.Duration(i) * time.Minute),
			Instance:  "a", Client: "1.2.3.4", Domain: "example.com", Action: "pass",
		}); err != nil {
			t.Fatalf("Insert: %v", err)
		}
	}
	// Two cumulative samples: 100 -> 120 queries (delta 20) and
	// 100000 -> 120000 µs (delta 20000) -> average 1000 µs per query.
	if err := store.AddStatsSample(ctx, StatsSample{Timestamp: now, Instance: "a", Queries: 100, Blocked: 10, Errors: 1, DurationUs: 100000}); err != nil {
		t.Fatalf("AddStatsSample: %v", err)
	}
	if err := store.AddStatsSample(ctx, StatsSample{Timestamp: now.Add(time.Minute), Instance: "a", Queries: 120, Blocked: 12, Errors: 1, DurationUs: 120000}); err != nil {
		t.Fatalf("AddStatsSample 2: %v", err)
	}

	// Clear query log: entries gone, stats untouched.
	if err := store.ClearQueryLog(ctx); err != nil {
		t.Fatalf("ClearQueryLog: %v", err)
	}
	entries, err := store.Query(ctx, "", "", "", "", "", time.Time{}, 0, 100)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("Query returned %d entries after clear, want 0", len(entries))
	}
	agg, err := store.AggregateStats(ctx, "", 5*time.Minute, time.Time{})
	if err != nil {
		t.Fatalf("AggregateStats: %v", err)
	}
	if agg.TotalQueries != 20 {
		t.Fatalf("AggregateStats total = %d after query-log clear, want 20", agg.TotalQueries)
	}
	if agg.AvgUs != 1000 {
		t.Fatalf("AggregateStats avg = %v µs, want 1000 (20000 µs / 20 queries)", agg.AvgUs)
	}

	// Reset stats: totals drop to zero; the next sample becomes a new baseline.
	if err := store.ClearStatsSamples(ctx); err != nil {
		t.Fatalf("ClearStatsSamples: %v", err)
	}
	agg, err = store.AggregateStats(ctx, "", 5*time.Minute, time.Time{})
	if err != nil {
		t.Fatalf("AggregateStats 2: %v", err)
	}
	if agg.TotalQueries != 0 {
		t.Fatalf("AggregateStats total after reset = %d, want 0", agg.TotalQueries)
	}
	if err := store.AddStatsSample(ctx, StatsSample{Timestamp: now.Add(2 * time.Minute), Instance: "a", Queries: 130, Blocked: 13, Errors: 1}); err != nil {
		t.Fatalf("AddStatsSample 3: %v", err)
	}
	agg, err = store.AggregateStats(ctx, "", 5*time.Minute, time.Time{})
	if err != nil {
		t.Fatalf("AggregateStats 3: %v", err)
	}
	if agg.TotalQueries != 0 {
		t.Fatalf("AggregateStats total after fresh baseline = %d, want 0", agg.TotalQueries)
	}
}

func TestQueryLogStoreClientStats(t *testing.T) {
	store, err := NewQueryLogStore(filepath.Join(t.TempDir(), "querylog.db"))
	if err != nil {
		t.Fatalf("NewQueryLogStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now()
	entries := []QueryLogEntry{
		{Timestamp: now.Add(-time.Minute), Instance: "a", Client: "laptop", Domain: "example.com", Action: "PASS"},
		{Timestamp: now.Add(-2 * time.Minute), Instance: "a", Client: "laptop", Domain: "ads.test", Action: "BLOCK"},
		{Timestamp: now.Add(-3 * time.Minute), Instance: "a", Client: "laptop", Domain: "health_check", Action: "PASS"},
		{Timestamp: now.Add(-4 * time.Minute), Instance: "b", Client: "1.2.3.4", Domain: "example.com", Action: "PASS"},
		{Timestamp: now.Add(-5 * time.Minute), Instance: "b", Client: "1.2.3.4", Domain: "tracker.test", Action: "BLOCK"},
	}
	for _, e := range entries {
		if err := store.Insert(ctx, e); err != nil {
			t.Fatalf("Insert: %v", err)
		}
	}

	// All instances: health checks excluded, client "laptop" and IP both present.
	stats, err := store.ClientStats(ctx, "", now.Add(-24*time.Hour), 250)
	if err != nil {
		t.Fatalf("ClientStats: %v", err)
	}
	if len(stats) != 2 {
		t.Fatalf("ClientStats returned %d clients, want 2", len(stats))
	}
	var laptop, ip *ClientStat
	for i := range stats {
		switch stats[i].Client {
		case "laptop":
			laptop = &stats[i]
		case "1.2.3.4":
			ip = &stats[i]
		}
	}
	if laptop == nil || laptop.Kind != "client" || laptop.Queries != 2 || laptop.Blocked != 1 {
		t.Errorf("laptop stat = %+v, want kind=client queries=2 blocked=1", laptop)
	}
	if ip == nil || ip.Kind != "ip" || ip.Queries != 2 || ip.Blocked != 1 {
		t.Errorf("ip stat = %+v, want kind=ip queries=2 blocked=1", ip)
	}

	// Instance filter narrows to instance "a" only.
	stats, err = store.ClientStats(ctx, "a", now.Add(-24*time.Hour), 250)
	if err != nil {
		t.Fatalf("ClientStats(a): %v", err)
	}
	if len(stats) != 1 || stats[0].Client != "laptop" || stats[0].Queries != 2 {
		t.Fatalf("ClientStats(a) = %+v, want only laptop with 2 queries", stats)
	}

	// Since window excludes everything.
	stats, err = store.ClientStats(ctx, "", now.Add(time.Hour), 250)
	if err != nil {
		t.Fatalf("ClientStats(since): %v", err)
	}
	if len(stats) != 0 {
		t.Fatalf("ClientStats(since) returned %d clients, want 0", len(stats))
	}
}

func TestQueryLogStoreTopDomains(t *testing.T) {
	store, err := NewQueryLogStore(filepath.Join(t.TempDir(), "querylog.db"))
	if err != nil {
		t.Fatalf("NewQueryLogStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now()
	entries := []QueryLogEntry{
		{Timestamp: now.Add(-time.Minute), Instance: "a", Client: "c", Domain: "example.com", Action: "PASS"},
		{Timestamp: now.Add(-2 * time.Minute), Instance: "a", Client: "c", Domain: "example.com", Action: "PASS"},
		{Timestamp: now.Add(-3 * time.Minute), Instance: "a", Client: "c", Domain: "example.com", Action: "BLOCK"},
		{Timestamp: now.Add(-4 * time.Minute), Instance: "a", Client: "c", Domain: "news.test", Action: "PASS"},
		{Timestamp: now.Add(-5 * time.Minute), Instance: "a", Client: "c", Domain: "health_check", Action: "PASS"},
		{Timestamp: now.Add(-6 * time.Minute), Instance: "b", Client: "c", Domain: "example.com", Action: "PASS"},
	}
	for _, e := range entries {
		if err := store.Insert(ctx, e); err != nil {
			t.Fatalf("Insert: %v", err)
		}
	}

	domains, err := store.TopDomains(ctx, "", now.Add(-24*time.Hour), 10, "")
	if err != nil {
		t.Fatalf("TopDomains: %v", err)
	}
	if len(domains) != 2 {
		t.Fatalf("TopDomains returned %d domains, want 2 (health_check excluded): %+v", len(domains), domains)
	}
	// Most frequent first, health_check probe excluded from the ranking.
	if domains[0].Domain != "example.com" || domains[0].Queries != 4 || domains[0].Blocked != 1 {
		t.Errorf("top = %+v, want example.com with 4 queries / 1 blocked", domains[0])
	}
	if domains[1].Domain != "news.test" || domains[1].Queries != 1 || domains[1].Blocked != 0 {
		t.Errorf("second = %+v, want news.test with 1 query", domains[1])
	}

	// Limit truncates and an instance filter narrows the tally.
	domains, err = store.TopDomains(ctx, "", now.Add(-24*time.Hour), 1, "")
	if err != nil {
		t.Fatalf("TopDomains(limit=1): %v", err)
	}
	if len(domains) != 1 || domains[0].Domain != "example.com" {
		t.Errorf("TopDomains(limit=1) = %+v, want only example.com", domains)
	}
	domains, err = store.TopDomains(ctx, "b", now.Add(-24*time.Hour), 10, "")
	if err != nil {
		t.Fatalf("TopDomains(b): %v", err)
	}
	if len(domains) != 1 || domains[0].Queries != 1 {
		t.Errorf("TopDomains(b) = %+v, want one example.com entry with 1 query", domains)
	}

	// Empty window yields an empty, non-nil slice.
	domains, err = store.TopDomains(ctx, "", now.Add(time.Hour), 10, "")
	if err != nil {
		t.Fatalf("TopDomains(since): %v", err)
	}
	if len(domains) != 0 || domains == nil {
		t.Fatalf("TopDomains(since) = %#v, want empty slice", domains)
	}

	// Action filters split the ranking: PASS drops blocked queries, BLOCK
	// ranks by blocked count only.
	domains, err = store.TopDomains(ctx, "", now.Add(-24*time.Hour), 10, "PASS")
	if err != nil {
		t.Fatalf("TopDomains(PASS): %v", err)
	}
	if len(domains) != 2 || domains[0].Domain != "example.com" || domains[0].Queries != 3 || domains[0].Blocked != 0 {
		t.Errorf("TopDomains(PASS) = %+v, want example.com with 3 queries / 0 blocked", domains)
	}
	domains, err = store.TopDomains(ctx, "", now.Add(-24*time.Hour), 10, "BLOCK")
	if err != nil {
		t.Fatalf("TopDomains(BLOCK): %v", err)
	}
	if len(domains) != 1 || domains[0].Domain != "example.com" || domains[0].Queries != 1 {
		t.Errorf("TopDomains(BLOCK) = %+v, want only example.com with 1 blocked query", domains)
	}
}

func TestQueryLogStoreQueryCountAndPagination(t *testing.T) {
	store, err := NewQueryLogStore(filepath.Join(t.TempDir(), "querylog.db"))
	if err != nil {
		t.Fatalf("NewQueryLogStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now()
	// 4 pass + 2 block for example.com, 1 empty-domain (excluded), 1 health_check (excluded).
	for i := 0; i < 4; i++ {
		if err := store.Insert(ctx, QueryLogEntry{Timestamp: now.Add(-time.Duration(i) * time.Minute), Instance: "a", Client: "c", Domain: "example.com", Action: "PASS"}); err != nil {
			t.Fatalf("Insert: %v", err)
		}
	}
	for i := 0; i < 2; i++ {
		if err := store.Insert(ctx, QueryLogEntry{Timestamp: now.Add(-time.Duration(i) * time.Minute), Instance: "a", Client: "c", Domain: "example.com", Action: "BLOCK"}); err != nil {
			t.Fatalf("Insert: %v", err)
		}
	}
	if err := store.Insert(ctx, QueryLogEntry{Timestamp: now, Instance: "a", Client: "c", Domain: "", Action: "PASS"}); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	if err := store.Insert(ctx, QueryLogEntry{Timestamp: now, Instance: "a", Client: "c", Domain: "health_check", Action: "PASS"}); err != nil {
		t.Fatalf("Insert: %v", err)
	}

	// All actions: 4 pass + 2 block = 6 (empty + health_check excluded).
	if n, err := store.QueryCount(ctx, "", "", "", "", "", now.Add(-24*time.Hour)); err != nil {
		t.Fatalf("QueryCount: %v", err)
	} else if n != 6 {
		t.Errorf("QueryCount = %d, want 6", n)
	}

	// Action filter: pass=4, block=2.
	if n, err := store.QueryCount(ctx, "", "", "PASS", "", "", now.Add(-24*time.Hour)); err != nil {
		t.Fatalf("QueryCount(PASS): %v", err)
	} else if n != 4 {
		t.Errorf("QueryCount(PASS) = %d, want 4", n)
	}
	if n, err := store.QueryCount(ctx, "", "", "BLOCK", "", "", now.Add(-24*time.Hour)); err != nil {
		t.Fatalf("QueryCount(BLOCK): %v", err)
	} else if n != 2 {
		t.Errorf("QueryCount(BLOCK) = %d, want 2", n)
	}

	// Pagination: limit 2, offset 0 then 2 yields disjoint, stable pages
	// (newest first), totaling 6 with no overlap.
	p0, err := store.Query(ctx, "", "", "", "", "", now.Add(-24*time.Hour), 0, 2)
	if err != nil {
		t.Fatalf("Query page0: %v", err)
	}
	p1, err := store.Query(ctx, "", "", "", "", "", now.Add(-24*time.Hour), 2, 2)
	if err != nil {
		t.Fatalf("Query page1: %v", err)
	}
	if len(p0) != 2 || len(p1) != 2 {
		t.Fatalf("pages = %d,%d want 2,2", len(p0), len(p1))
	}
	if p0[0].ID == p1[0].ID {
		t.Errorf("pagination overlapped: p0 first == p1 first (%d)", p0[0].ID)
	}
	// Newest page's first row is the most recent overall.
	if p0[0].Timestamp.Before(p1[0].Timestamp) {
		t.Errorf("page0 first %v should be >= page1 first %v", p0[0].Timestamp, p1[0].Timestamp)
	}
}

func TestQueryLogStoreCachedFilter(t *testing.T) {
	store, err := NewQueryLogStore(filepath.Join(t.TempDir(), "querylog.db"))
	if err != nil {
		t.Fatalf("NewQueryLogStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now()
	for i := 0; i < 3; i++ {
		if err := store.Insert(ctx, QueryLogEntry{Timestamp: now.Add(-time.Duration(i) * time.Minute), Instance: "a", Client: "c", Domain: "example.com", Action: "PASS", Cached: true, DurationUs: 10}); err != nil {
			t.Fatalf("Insert cached: %v", err)
		}
	}
	for i := 0; i < 2; i++ {
		if err := store.Insert(ctx, QueryLogEntry{Timestamp: now.Add(-time.Duration(i) * time.Minute), Instance: "a", Client: "c", Domain: "other.com", Action: "PASS", Cached: false, DurationUs: 5000}); err != nil {
			t.Fatalf("Insert uncached: %v", err)
		}
	}

	// No filter: 5 total.
	if n, err := store.QueryCount(ctx, "", "", "", "", "", now.Add(-time.Hour)); err != nil {
		t.Fatalf("QueryCount: %v", err)
	} else if n != 5 {
		t.Errorf("QueryCount = %d, want 5", n)
	}
	// Cached only: 3.
	if n, err := store.QueryCount(ctx, "", "", "", "1", "", now.Add(-time.Hour)); err != nil {
		t.Fatalf("QueryCount cached=1: %v", err)
	} else if n != 3 {
		t.Errorf("QueryCount cached=1 = %d, want 3", n)
	}
	// Uncached only: 2.
	if n, err := store.QueryCount(ctx, "", "", "", "0", "", now.Add(-time.Hour)); err != nil {
		t.Fatalf("QueryCount cached=0: %v", err)
	} else if n != 2 {
		t.Errorf("QueryCount cached=0 = %d, want 2", n)
	}
	// Query with cached=1 returns only cached entries.
	entries, err := store.Query(ctx, "", "", "", "1", "", now.Add(-time.Hour), 0, 100)
	if err != nil {
		t.Fatalf("Query cached=1: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("Query cached=1 returned %d entries, want 3", len(entries))
	}
	for _, e := range entries {
		if !e.Cached {
			t.Error("expected all entries to be cached")
		}
	}
}

func TestClientNames(t *testing.T) {
	store, err := NewQueryLogStore(filepath.Join(t.TempDir(), "querylog.db"))
	if err != nil {
		t.Fatalf("NewQueryLogStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	if err := store.SetClientName(ctx, "laptop", "Kids Laptop"); err != nil {
		t.Fatalf("SetClientName: %v", err)
	}
	if err := store.SetClientName(ctx, "1.2.3.4", "Living Room TV"); err != nil {
		t.Fatalf("SetClientName 2: %v", err)
	}
	names, err := store.ClientNames(ctx)
	if err != nil {
		t.Fatalf("ClientNames: %v", err)
	}
	if names["laptop"] != "Kids Laptop" || names["1.2.3.4"] != "Living Room TV" {
		t.Fatalf("ClientNames = %v", names)
	}

	// Rename overrides; empty clears.
	if err := store.SetClientName(ctx, "laptop", "Gaming Rig"); err != nil {
		t.Fatalf("SetClientName rename: %v", err)
	}
	if err := store.SetClientName(ctx, "1.2.3.4", ""); err != nil {
		t.Fatalf("SetClientName clear: %v", err)
	}
	names, err = store.ClientNames(ctx)
	if err != nil {
		t.Fatalf("ClientNames 2: %v", err)
	}
	if names["laptop"] != "Gaming Rig" {
		t.Fatalf("renamed laptop = %q, want Gaming Rig", names["laptop"])
	}
	if _, ok := names["1.2.3.4"]; ok {
		t.Fatalf("cleared 1.2.3.4 still present: %v", names)
	}

	// Names propagate into stats and query entries.
	now := time.Now()
	for _, e := range []QueryLogEntry{
		{Timestamp: now, Instance: "a", Client: "laptop", Domain: "example.com", Action: "PASS"},
		{Timestamp: now.Add(time.Second), Instance: "a", Client: "7.7.7.7", Domain: "example.com", Action: "PASS"},
	} {
		if err := store.Insert(ctx, e); err != nil {
			t.Fatalf("Insert: %v", err)
		}
	}
	stats, err := store.ClientStats(ctx, "", now.Add(-time.Hour), 250)
	if err != nil {
		t.Fatalf("ClientStats: %v", err)
	}
	for _, s := range stats {
		if s.Client == "laptop" && s.Name != "Gaming Rig" {
			t.Errorf("ClientStats name = %q, want Gaming Rig", s.Name)
		}
		if s.Client == "7.7.7.7" && s.Name != "" {
			t.Errorf("ClientStats unnamed got %q", s.Name)
		}
	}
	entries, err := store.Query(ctx, "", "Gaming Rig", "", "", "", now.Add(-time.Hour), 0, 100)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(entries) != 1 || entries[0].Client != "laptop" || entries[0].Name != "Gaming Rig" {
		t.Fatalf("Query by name = %+v, want one laptop entry named Gaming Rig", entries)
	}
	// The total must agree with the page for the same filter.
	n, err := store.QueryCount(ctx, "", "Gaming Rig", "", "", "", now.Add(-time.Hour))
	if err != nil {
		t.Fatalf("QueryCount: %v", err)
	}
	if n != len(entries) {
		t.Fatalf("QueryCount by name = %d, want %d", n, len(entries))
	}
}

func TestQueryLogStoreCacheStats(t *testing.T) {
	store, err := NewQueryLogStore(filepath.Join(t.TempDir(), "querylog.db"))
	if err != nil {
		t.Fatalf("NewQueryLogStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now()
	entries := []QueryLogEntry{
		{Timestamp: now.Add(-time.Minute), Instance: "a", Client: "c", Domain: "example.com", Action: "PASS", Cached: true, DurationUs: 200},
		{Timestamp: now.Add(-2 * time.Minute), Instance: "a", Client: "c", Domain: "foo.com", Action: "PASS", Cached: false, DurationUs: 5000},
		{Timestamp: now.Add(-3 * time.Minute), Instance: "a", Client: "c", Domain: "ads.test", Action: "BLOCK"},
		{Timestamp: now.Add(-4 * time.Minute), Instance: "a", Client: "c", Domain: "health_check", Action: "PASS"},
		{Timestamp: now.Add(-5 * time.Minute), Instance: "b", Client: "c", Domain: "example.com", Action: "PASS", Cached: true, DurationUs: 100},
	}
	for _, e := range entries {
		if err := store.Insert(ctx, e); err != nil {
			t.Fatalf("Insert: %v", err)
		}
	}

	stats, err := store.CacheStats(ctx, "", now.Add(-24*time.Hour))
	if err != nil {
		t.Fatalf("CacheStats: %v", err)
	}
	if len(stats) != 2 {
		t.Fatalf("CacheStats returned %d instances, want 2: %+v", len(stats), stats)
	}
	// a: 2 resolved (BLOCK + health_check excluded), 1 cached -> 50%.
	// b: 1 resolved, 1 cached -> 100%.
	if a := stats["a"]; a.Queries != 2 || a.CachedQueries != 1 || a.PercentCached != 50 {
		t.Errorf("instance a = %+v, want 2/1/50", a)
	}
	if b := stats["b"]; b.Queries != 1 || b.CachedQueries != 1 || b.PercentCached != 100 {
		t.Errorf("instance b = %+v, want 1/1/100", b)
	}
	// Average latency: a cached=200us, fetched=5000us. b cached=100us, no fetched.
	if a := stats["a"]; a.AvgCachedUs != 200 || a.AvgFetchedUs != 5000 {
		t.Errorf("instance a avg latency = %+.1f/%.1f, want 200/5000", a.AvgCachedUs, a.AvgFetchedUs)
	}
	if b := stats["b"]; b.AvgCachedUs != 100 || b.AvgFetchedUs != 0 {
		t.Errorf("instance b avg latency = %+.1f/%.1f, want 100/0", b.AvgCachedUs, b.AvgFetchedUs)
	}

	// Instance filter narrows to a single instance.
	stats, err = store.CacheStats(ctx, "a", now.Add(-24*time.Hour))
	if err != nil {
		t.Fatalf("CacheStats(a): %v", err)
	}
	if len(stats) != 1 {
		t.Fatalf("CacheStats(a) returned %d instances, want 1", len(stats))
	}

	// Since window excludes everything.
	stats, err = store.CacheStats(ctx, "", now.Add(time.Hour))
	if err != nil {
		t.Fatalf("CacheStats(since): %v", err)
	}
	if len(stats) != 0 {
		t.Fatalf("CacheStats(since) returned %d instances, want 0", len(stats))
	}
}

func TestCacheStatsQueryIsWindowScoped(t *testing.T) {
	store, err := NewQueryLogStore(filepath.Join(t.TempDir(), "querylog.db"))
	if err != nil {
		t.Fatalf("NewQueryLogStore: %v", err)
	}
	defer store.Close()

	// The cache page runs this query on every load: it must seek the requested
	// window on the covering index, never scan the instance index (which covers
	// the whole retention window and does a table lookup per row).
	rows, err := store.db.Query("EXPLAIN QUERY PLAN "+cacheStatsSQL("", true), time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	defer rows.Close()
	var plan string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan plan: %v", err)
		}
		plan += detail + "\n"
	}
	if !strings.Contains(plan, "USING COVERING INDEX idx_query_log_cache_stats (timestamp>?)") {
		t.Errorf("CacheStats does not seek its window on the covering index:\n%s", plan)
	}
}

// insertOneCacheStatRow writes a single cached PASS row for instance "a".
func insertOneCacheStatRow(t *testing.T, store *QueryLogStore, now time.Time) {
	t.Helper()
	if err := store.Insert(context.Background(), QueryLogEntry{Timestamp: now.Add(-time.Minute), Instance: "a", Client: "c", Domain: "example.com", Action: "PASS", Cached: true, DurationUs: 100}); err != nil {
		t.Fatalf("Insert: %v", err)
	}
}

func TestQueryLogStoreCacheStatsWithoutIndex(t *testing.T) {
	path := filepath.Join(t.TempDir(), "querylog.db")
	// A table squatting on the index name makes the real CREATE INDEX fail, so
	// this exercises the failed-build path end to end, not a faked flag.
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE idx_query_log_cache_stats (x INTEGER)`); err != nil {
		t.Fatalf("plant table: %v", err)
	}
	db.Close()

	store, err := NewQueryLogStore(path)
	if err != nil {
		t.Fatalf("NewQueryLogStore must survive a failed index build: %v", err)
	}
	defer store.Close()
	if store.hasCacheStatsIndex.Load() {
		t.Fatal("hasCacheStatsIndex is true although the index could not be created")
	}

	ctx := context.Background()
	now := time.Now()
	insertOneCacheStatRow(t, store, now)

	stats, err := store.CacheStats(ctx, "", now.Add(-24*time.Hour))
	if err != nil {
		t.Fatalf("CacheStats without the index: %v", err)
	}
	if a := stats["a"]; a.Queries != 1 || a.CachedQueries != 1 {
		t.Errorf("instance a = %+v, want 1/1", a)
	}
}

func TestQueryLogStoreCacheStatsRecoversFromDroppedIndex(t *testing.T) {
	store, err := NewQueryLogStore(filepath.Join(t.TempDir(), "querylog.db"))
	if err != nil {
		t.Fatalf("NewQueryLogStore: %v", err)
	}
	defer store.Close()
	if !store.hasCacheStatsIndex.Load() {
		t.Fatal("fresh store should have built idx_query_log_cache_stats")
	}

	ctx := context.Background()
	now := time.Now()
	insertOneCacheStatRow(t, store, now)

	// Index dropped under a live daemon: the first pinned query fails, and the
	// store must retry unpinned and clear the flag instead of 502ing forever.
	if _, err := store.db.Exec("DROP INDEX idx_query_log_cache_stats"); err != nil {
		t.Fatalf("drop index: %v", err)
	}
	stats, err := store.CacheStats(ctx, "", now.Add(-24*time.Hour))
	if err != nil {
		t.Fatalf("CacheStats after the index vanished: %v", err)
	}
	if a := stats["a"]; a.Queries != 1 || a.CachedQueries != 1 {
		t.Errorf("instance a = %+v, want 1/1", a)
	}
	if store.hasCacheStatsIndex.Load() {
		t.Error("hasCacheStatsIndex still true after the index was dropped")
	}
}

func TestQueryLogStoreTopCachedDomains(t *testing.T) {
	store, err := NewQueryLogStore(filepath.Join(t.TempDir(), "querylog.db"))
	if err != nil {
		t.Fatalf("NewQueryLogStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now()
	entries := []QueryLogEntry{
		{Timestamp: now.Add(-time.Minute), Instance: "a", Client: "c", Domain: "example.com", Action: "PASS", Cached: false, DurationUs: 5000},
		{Timestamp: now.Add(-2 * time.Minute), Instance: "a", Client: "c", Domain: "example.com", Action: "PASS", Cached: false, DurationUs: 6000},
		{Timestamp: now.Add(-3 * time.Minute), Instance: "a", Client: "c", Domain: "example.com", Action: "PASS", Cached: true, DurationUs: 100},
		{Timestamp: now.Add(-4 * time.Minute), Instance: "a", Client: "c", Domain: "foo.test", Action: "PASS", Cached: true, DurationUs: 50},
		{Timestamp: now.Add(-5 * time.Minute), Instance: "a", Client: "c", Domain: "ads.test", Action: "BLOCK"},
		{Timestamp: now.Add(-6 * time.Minute), Instance: "a", Client: "c", Domain: "health_check", Action: "PASS"},
		{Timestamp: now.Add(-7 * time.Minute), Instance: "b", Client: "c", Domain: "foo.test", Action: "PASS", Cached: true, DurationUs: 200},
	}
	for _, e := range entries {
		if err := store.Insert(ctx, e); err != nil {
			t.Fatalf("Insert: %v", err)
		}
	}

	// example.com: 1 hit + 2 misses = 33.3% hit rate.
	// foo.test: 2 hits + 0 misses = 100% hit rate, sorted #1 by hit count.
	// ads.test (BLOCK) and health_check are excluded.
	doms, err := store.TopCachedDomains(ctx, "", now.Add(-24*time.Hour), 0, 10)
	if err != nil {
		t.Fatalf("TopCachedDomains: %v", err)
	}
	if len(doms) != 2 {
		t.Fatalf("got %d domains, want 2: %+v", len(doms), doms)
	}
	if doms[0].Domain != "foo.test" {
		t.Errorf("got %q first, want foo.test: %+v", doms[0].Domain, doms)
	}
	// Pagination: offset 1 returns only example.com.
	doms, err = store.TopCachedDomains(ctx, "", now.Add(-24*time.Hour), 1, 10)
	if err != nil {
		t.Fatalf("TopCachedDomains(offset): %v", err)
	}
	if len(doms) != 1 || doms[0].Domain != "example.com" {
		t.Errorf("offset 1 = %+v, want only example.com", doms)
	}
	// Count matches distinct domains with cache hits.
	count, err := store.TopCachedDomainsCount(ctx, "", now.Add(-24*time.Hour))
	if err != nil {
		t.Fatalf("TopCachedDomainsCount: %v", err)
	}
	if count != 2 {
		t.Errorf("count = %d, want 2", count)
	}
	// Instance filter narrows to instance a (example.com 1 hit, foo.test 1 hit).
	doms, err = store.TopCachedDomains(ctx, "a", now.Add(-24*time.Hour), 0, 10)
	if err != nil {
		t.Fatalf("TopCachedDomains(a): %v", err)
	}
	if len(doms) != 2 {
		t.Fatalf("instance a = %d domains, want 2: %+v", len(doms), doms)
	}
	// Empty window returns nothing.
	doms, err = store.TopCachedDomains(ctx, "", now.Add(time.Hour), 0, 10)
	if err != nil {
		t.Fatalf("TopCachedDomains(since): %v", err)
	}
	if len(doms) != 0 {
		t.Fatalf("got %d domains in empty window, want 0", len(doms))
	}
}

func TestQueryLogStoreRetention(t *testing.T) {
	store, err := NewQueryLogStore(filepath.Join(t.TempDir(), "querylog.db"))
	if err != nil {
		t.Fatalf("NewQueryLogStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now()
	old := now.Add(-48 * time.Hour)
	for _, ts := range []time.Time{now, old} {
		if err := store.Insert(ctx, QueryLogEntry{Timestamp: ts, Instance: "a", Client: "c", Domain: "example.com", Action: "PASS"}); err != nil {
			t.Fatalf("Insert(%v): %v", ts, err)
		}
	}
	if st := store.Retention(); st != defaultQueryLogRetention {
		t.Fatalf("default retention = %v, want %v", st, defaultQueryLogRetention)
	}

	// Widening the window keeps everything.
	store.SetRetention(7 * 24 * time.Hour)
	entries, err := store.Query(ctx, "", "", "", "", "", now.Add(-7*24*time.Hour), 0, 100)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("after widen = %d entries, want 2", len(entries))
	}

	// Shrinking below the oldest entry prunes it immediately.
	store.SetRetention(24 * time.Hour)
	if st := store.Retention(); st != 24*time.Hour {
		t.Fatalf("retention after SetRetention = %v, want 24h", st)
	}
	entries, err = store.Query(ctx, "", "", "", "", "", now.Add(-7*24*time.Hour), 0, 100)
	if err != nil {
		t.Fatalf("Query after shrink: %v", err)
	}
	if len(entries) != 1 || entries[0].Timestamp.Equal(old) {
		t.Fatalf("after shrink = %+v, want only the fresh entry", entries)
	}
}

func TestQueryLogStoreUpstreamErrors(t *testing.T) {
	store, err := NewQueryLogStore(filepath.Join(t.TempDir(), "querylog.db"))
	if err != nil {
		t.Fatalf("NewQueryLogStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now()
	errs := []UpstreamError{
		{Timestamp: now.Add(-time.Minute), Instance: "a", Domain: "example.com", Message: "i/o timeout"},
		{Timestamp: now.Add(-2 * time.Minute), Instance: "a", Domain: "example.com", Message: "i/o timeout"},
		{Timestamp: now.Add(-3 * time.Minute), Instance: "a", Domain: "other.test", Message: "i/o timeout"},
		{Timestamp: now.Add(-4 * time.Minute), Instance: "b", Domain: "example.com", Message: "connection refused"},
		{Timestamp: now.Add(-5 * time.Minute), Instance: "b", Domain: "example.com", Message: "connection refused"},
	}
	for _, e := range errs {
		if err := store.RecordUpstreamError(ctx, e); err != nil {
			t.Fatalf("RecordUpstreamError: %v", err)
		}
	}
	// Repeats coalesce into one row with a count, so an outage cannot write
	// one row per failed query.
	var rows, total int
	if err := store.db.QueryRow(
		`SELECT COUNT(*), COALESCE(SUM(count), 0) FROM upstream_errors WHERE instance = 'a' AND domain = 'example.com'`,
	).Scan(&rows, &total); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if rows != 1 || total != 2 {
		t.Fatalf("coalesced rows=%d count=%d, want 1 row with count 2", rows, total)
	}

	stats, err := store.UpstreamErrorStats(ctx, "", now.Add(-24*time.Hour), 100)
	if err != nil {
		t.Fatalf("UpstreamErrorStats: %v", err)
	}
	if len(stats) != 3 {
		t.Fatalf("UpstreamErrorStats returned %d groups, want 3", len(stats))
	}
	// Most frequent first: "i/o timeout"@example.com (2) beats the singleton groups.
	if stats[0].Count != 2 || stats[0].Message != "i/o timeout" || stats[0].Domain != "example.com" {
		t.Errorf("top group = %+v, want i/o timeout/example.com with count 2", stats[0])
	}
	if stats[0].FirstSeen.After(stats[0].LastSeen) {
		t.Errorf("first_seen %v after last_seen %v", stats[0].FirstSeen, stats[0].LastSeen)
	}
	for _, st := range stats {
		if st.Count <= 0 {
			t.Errorf("group %+v has non-positive count", st)
		}
	}

	// The dashboard stat reads this count so it matches the page.
	if n, err := store.UpstreamErrorCount(ctx, "", now.Add(-24*time.Hour)); err != nil {
		t.Fatalf("UpstreamErrorCount: %v", err)
	} else if n != 5 {
		t.Errorf("UpstreamErrorCount = %d, want 5", n)
	}
	if n, err := store.UpstreamErrorCount(ctx, "a", now.Add(-24*time.Hour)); err != nil {
		t.Fatalf("UpstreamErrorCount(a): %v", err)
	} else if n != 3 {
		t.Errorf("UpstreamErrorCount(a) = %d, want 3", n)
	}

	// Instance filter narrows to one instance.
	stats, err = store.UpstreamErrorStats(ctx, "b", now.Add(-24*time.Hour), 100)
	if err != nil {
		t.Fatalf("UpstreamErrorStats(b): %v", err)
	}
	if len(stats) != 1 || stats[0].Instance != "b" || stats[0].Count != 2 {
		t.Fatalf("UpstreamErrorStats(b) = %+v, want one b group with count 2", stats)
	}

	// Since window excludes everything.
	stats, err = store.UpstreamErrorStats(ctx, "", now.Add(time.Hour), 100)
	if err != nil {
		t.Fatalf("UpstreamErrorStats(since): %v", err)
	}
	if len(stats) != 0 {
		t.Fatalf("UpstreamErrorStats(since) returned %d groups, want 0", len(stats))
	}

	// Clear only instance "a"; "b" must survive.
	if err := store.ClearUpstreamErrors(ctx, "a"); err != nil {
		t.Fatalf("ClearUpstreamErrors(a): %v", err)
	}
	stats, err = store.UpstreamErrorStats(ctx, "", now.Add(-24*time.Hour), 100)
	if err != nil {
		t.Fatalf("UpstreamErrorStats after clear: %v", err)
	}
	if len(stats) != 1 || stats[0].Instance != "b" || stats[0].Count != 2 {
		t.Fatalf("after clear(a) = %+v, want only the b group with count 2", stats)
	}

	// Clearing everything empties the table.
	if err := store.ClearUpstreamErrors(ctx, ""); err != nil {
		t.Fatalf("ClearUpstreamErrors(all): %v", err)
	}
	stats, err = store.UpstreamErrorStats(ctx, "", now.Add(-24*time.Hour), 100)
	if err != nil {
		t.Fatalf("UpstreamErrorStats after clear-all: %v", err)
	}
	if len(stats) != 0 {
		t.Fatalf("after clear-all = %+v, want no groups", stats)
	}
}

func TestQueryLogStoreBatchWriter(t *testing.T) {
	store, err := NewQueryLogStore(filepath.Join(t.TempDir(), "querylog.db"))
	if err != nil {
		t.Fatalf("NewQueryLogStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now()
	const n = 2000
	for i := 0; i < n; i++ {
		store.Enqueue(QueryLogEntry{
			Timestamp: now.Add(time.Duration(i) * time.Millisecond),
			Instance:  "a", Client: "batch-client", Domain: "example.com", Action: "PASS",
			DurationUs: int64(i),
			Cached:     i%2 == 0,
		})
	}

	// The async writer should flush everything shortly after the last enqueue.
	deadline := time.Now().Add(5 * time.Second)
	for {
		entries, err := store.Query(ctx, "", "", "", "", "", time.Time{}, 0, 10000)
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		if len(entries) == n {
			if entries[0].Client != "batch-client" || entries[0].DurationUs != int64(n-1) {
				t.Fatalf("batch roundtrip mismatch: first=%+v", entries[0])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("batch writer flushed %d/%d entries before deadline", len(entries), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestQueryLogProtoFilter(t *testing.T) {
	store, err := NewQueryLogStore(filepath.Join(t.TempDir(), "querylog.db"))
	if err != nil {
		t.Fatalf("NewQueryLogStore: %v", err)
	}
	defer store.Close()
	ctx := context.Background()
	now := time.Now()
	for _, e := range []QueryLogEntry{
		{Timestamp: now, Instance: "a", Client: "c", Domain: "doh.test", Action: "PASS", Proto: "doh"},
		{Timestamp: now, Instance: "a", Client: "c", Domain: "dns.test", Action: "PASS", Proto: "dns"},
	} {
		if err := store.Insert(ctx, e); err != nil {
			t.Fatalf("Insert: %v", err)
		}
	}
	for _, tc := range []struct {
		proto string
		want  int
	}{
		{"", 2}, {"doh", 1}, {"dns", 1}, {"bogus", 2},
	} {
		entries, err := store.Query(ctx, "", "", "", "", tc.proto, now.Add(-time.Hour), 0, 100)
		if err != nil {
			t.Fatalf("Query proto=%q: %v", tc.proto, err)
		}
		if len(entries) != tc.want {
			t.Errorf("Query proto=%q returned %d entries, want %d", tc.proto, len(entries), tc.want)
		}
		if tc.proto == "doh" || tc.proto == "dns" {
			for _, e := range entries {
				if e.Proto != tc.proto {
					t.Errorf("Query proto=%q returned entry with proto=%q", tc.proto, e.Proto)
				}
			}
		}
		n, err := store.QueryCount(ctx, "", "", "", "", tc.proto, now.Add(-time.Hour))
		if err != nil {
			t.Fatalf("QueryCount proto=%q: %v", tc.proto, err)
		}
		if n != tc.want {
			t.Errorf("QueryCount proto=%q = %d, want %d", tc.proto, n, tc.want)
		}
	}
}

func TestTruncateAnswersForJSONBound(t *testing.T) {
	// Audit 2026-10-01 #12: truncation must bound storage with a prefix of
	// the input, and be maximal (one more answer would not fit).
	answers := make([]control.Answer, 0, 200)
	for i := 0; i < 200; i++ {
		answers = append(answers, control.Answer{Type: "TXT", Data: strings.Repeat("x", 500)})
	}
	got := truncateAnswersForJSON(answers)
	b, _ := json.Marshal(got)
	if len(b) > maxAnswersJSON {
		t.Fatalf("truncated JSON len=%d, want <= %d", len(b), maxAnswersJSON)
	}
	if len(got) == 0 || len(got) >= len(answers) {
		t.Fatalf("truncated %d answers to %d, want a non-empty strict prefix", len(answers), len(got))
	}
	for i := range got {
		if got[i] != answers[i] {
			t.Fatalf("truncated answer %d mutated", i)
		}
	}
	// Maximality: re-adding the next dropped answer must overflow again.
	extended := append(append([]control.Answer{}, got...), answers[len(got)])
	if eb, _ := json.Marshal(extended); len(eb) <= maxAnswersJSON {
		t.Errorf("truncation not maximal: %d answers still fit", len(extended))
	}
	// Small inputs pass through untouched.
	small := []control.Answer{{Type: "A", Data: "1.2.3.4"}}
	if out := truncateAnswersForJSON(small); len(out) != 1 {
		t.Errorf("small input truncated to %d, want 1", len(out))
	}
	if out := truncateAnswersForJSON(nil); out != nil {
		t.Errorf("nil input = %v, want nil", out)
	}
}

func TestQueryPageTotalMatchesCount(t *testing.T) {
	// Audit 2026-10-01 #13: the window-function total must equal the
	// standalone count, on every page and under a text filter.
	store, err := NewQueryLogStore(filepath.Join(t.TempDir(), "querylog-page.db"))
	if err != nil {
		t.Fatalf("NewQueryLogStore: %v", err)
	}
	defer store.Close()
	ctx := context.Background()
	now := time.Now()
	for i := 0; i < 5; i++ {
		if err := store.Insert(ctx, QueryLogEntry{Timestamp: now.Add(-time.Duration(i) * time.Minute), Instance: "a", Client: "c", Domain: "example.com", Action: "PASS"}); err != nil {
			t.Fatalf("Insert: %v", err)
		}
	}
	since := now.Add(-24 * time.Hour)
	p0, total0, err := store.QueryPage(ctx, "", "", "", "", "", since, 0, 2)
	if err != nil {
		t.Fatalf("QueryPage: %v", err)
	}
	if len(p0) != 2 || total0 != 5 {
		t.Errorf("page0 = %d rows total=%d, want 2 rows total=5", len(p0), total0)
	}
	_, total1, err := store.QueryPage(ctx, "", "", "", "", "", since, 4, 2)
	if err != nil {
		t.Fatalf("QueryPage last: %v", err)
	}
	if total1 != 5 {
		t.Errorf("last-page total = %d, want 5", total1)
	}
	got, totalF, err := store.QueryPage(ctx, "", "example", "", "", "", since, 0, 100)
	if err != nil {
		t.Fatalf("QueryPage filter: %v", err)
	}
	n, err := store.QueryCount(ctx, "", "example", "", "", "", since)
	if err != nil {
		t.Fatalf("QueryCount: %v", err)
	}
	if totalF != n || len(got) != n {
		t.Errorf("filtered total=%d rows=%d count=%d, want all 5", totalF, len(got), n)
	}
}

func TestQueryLogStoreCommaFilter(t *testing.T) {
	// Commas separate alternative searches: "client1,client2" must match
	// either client, with whitespace/empty terms ignored and LIKE wildcards
	// still treated literally per term.
	store, err := NewQueryLogStore(filepath.Join(t.TempDir(), "querylog-filter.db"))
	if err != nil {
		t.Fatalf("NewQueryLogStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now()
	entries := []QueryLogEntry{
		{Timestamp: now.Add(-1 * time.Minute), Instance: "a", Client: "client1", Domain: "one.test", Action: "PASS"},
		{Timestamp: now.Add(-2 * time.Minute), Instance: "a", Client: "client2", Domain: "two.test", Action: "BLOCK"},
		{Timestamp: now.Add(-3 * time.Minute), Instance: "a", Client: "client3", Domain: "three.test", Action: "PASS"},
		{Timestamp: now.Add(-4 * time.Minute), Instance: "a", Client: "client4", Domain: "percent%host.test", Action: "PASS"},
	}
	for _, e := range entries {
		if err := store.Insert(ctx, e); err != nil {
			t.Fatalf("Insert: %v", err)
		}
	}
	if err := store.SetClientName(ctx, "client2", "Bob"); err != nil {
		t.Fatalf("SetClientName: %v", err)
	}

	tests := []struct {
		name   string
		filter string
		want   int
	}{
		{"two clients", "client1,client2", 2},
		{"spaces and empty terms", " client1 , , CLIENT2 , ", 2},
		{"client and domain", "client1,two.test", 2},
		{"friendly name", "client1,bob", 2},
		{"single term", "client1", 1},
		{"one match one miss", "client1,missing", 1},
		{"three terms", "client1,client2,client3", 3},
		{"wildcard stays literal", "percent%", 1},
		{"wildcard term with alternative", "percent%,client1", 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := store.Query(ctx, "", tc.filter, "", "", "", now.Add(-24*time.Hour), 0, 100)
			if err != nil {
				t.Fatalf("Query(%q): %v", tc.filter, err)
			}
			n, err := store.QueryCount(ctx, "", tc.filter, "", "", "", now.Add(-24*time.Hour))
			if err != nil {
				t.Fatalf("QueryCount(%q): %v", tc.filter, err)
			}
			if len(got) != tc.want || n != tc.want {
				t.Errorf("filter %q: rows=%d count=%d, want %d", tc.filter, len(got), n, tc.want)
			}
		})
	}
}
