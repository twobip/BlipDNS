package cache

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func mkMsg(name string, ttl uint32) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	m.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
		A:   []byte{1, 2, 3, 4},
	}}
	return m
}

func TestSetGetDecrementsTTL(t *testing.T) {
	c := New(time.Hour, 0)
	k := KeyOf(mkMsg("a.test", 60))
	c.Set(k, mkMsg("a.test", 60))
	got, ok := c.Get(k)
	if !ok {
		t.Fatal("expected hit")
	}
	if got.Answer[0].Header().Ttl == 60 {
		t.Error("expected TTL to be decremented below 60")
	}
}

func TestSetCapsAtRecordTTL(t *testing.T) {
	c := New(time.Hour, 0)
	c.now = func() time.Time { return time.Unix(1000, 0) }
	k := KeyOf(mkMsg("a.test", 60))
	c.Set(k, mkMsg("a.test", 60))
	// Past the record TTL the entry is gone: the cache never serves
	// records past the TTL their owner published.
	c.now = func() time.Time { return time.Unix(1061, 0) }
	if _, ok := c.Get(k); ok {
		t.Error("expected miss past the record TTL")
	}
}

func TestPurge(t *testing.T) {
	c := New(time.Hour, 0)
	c.Set(KeyOf(mkMsg("a.test", 60)), mkMsg("a.test", 60))
	c.Set(KeyOf(mkMsg("b.test", 60)), mkMsg("b.test", 60))
	if c.Len() != 2 {
		t.Fatalf("precondition: Len = %d, want 2", c.Len())
	}
	c.Purge()
	if c.Len() != 0 {
		t.Fatalf("Len after purge = %d, want 0", c.Len())
	}
	if _, ok := c.Get(KeyOf(mkMsg("a.test", 60))); ok {
		t.Error("expected miss after purge")
	}
	// cache must remain usable after purge
	k := KeyOf(mkMsg("a.test", 60))
	c.Set(k, mkMsg("a.test", 60))
	if _, ok := c.Get(k); !ok {
		t.Error("expected hit after re-insertion post-purge")
	}
}

func TestPurgeExpiredBound(t *testing.T) {
	c := New(time.Hour, 0)
	c.now = func() time.Time { return time.Unix(1000, 0) }
	for i := 0; i < 1090; i++ {
		name := fmt.Sprintf("gone%d.test", i)
		c.Set(KeyOf(mkMsg(name, 5)), mkMsg(name, 5))
	}
	for i := 0; i < 10; i++ {
		name := fmt.Sprintf("stay%d.test", i)
		c.Set(KeyOf(mkMsg(name, 3600)), mkMsg(name, 3600))
	}
	c.now = func() time.Time { return time.Unix(1011, 0) }
	c.purgeExpired()
	// 1090 expired, capped at 1024/pass: 66 expired + 10 fresh remain.
	if got := c.Len(); got != 76 {
		t.Fatalf("Len after capped purge = %d, want 76", got)
	}
	if _, ok := c.Get(KeyOf(mkMsg("stay0.test", 3600))); !ok {
		t.Error("fresh entry evicted by purgeExpired")
	}
	c.purgeExpired()
	if got := c.Len(); got != 10 {
		t.Fatalf("Len after second purge = %d, want 10", got)
	}
}

func TestExpiry(t *testing.T) {
	c := New(time.Hour, 0)
	c.now = func() time.Time { return time.Unix(1000, 0) }
	// inject an entry expiring at 1005
	k := KeyOf(mkMsg("a.test", 5))
	m := mkMsg("a.test", 5)
	c.Set(k, m)
	// before expiry
	c.now = func() time.Time { return time.Unix(1004, 0) }
	if _, ok := c.Get(k); !ok {
		t.Fatal("expected hit before expiry")
	}
	// after expiry
	c.now = func() time.Time { return time.Unix(1011, 0) }
	if _, ok := c.Get(k); ok {
		t.Fatal("expected miss after expiry")
	}
}

func TestCoalesce(t *testing.T) {
	c := New(time.Hour, 0)
	var calls int
	var mu sync.Mutex
	fn := func() (*dns.Msg, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		return mkMsg("a.test", 60), nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _ = c.DoHit(context.Background(), Key{Name: "k"}, fn)
		}()
	}
	wg.Wait()
	if calls != 1 {
		t.Errorf("expected single upstream call, got %d", calls)
	}
}

func TestDoHitReportsCacheSource(t *testing.T) {
	c := New(time.Hour, 0)
	calls := 0
	fn := func() (*dns.Msg, error) {
		calls++
		return mkMsg("a.test", 60), nil
	}
	// First call must miss and fetch.
	_, cached, err := c.DoHit(context.Background(), Key{Name: "k"}, fn)
	if err != nil || cached {
		t.Errorf("first DoHit: cached=%v err=%v, want miss", cached, err)
	}
	// Second call must be served from cache.
	_, cached, err = c.DoHit(context.Background(), Key{Name: "k"}, fn)
	if err != nil || !cached {
		t.Errorf("second DoHit: cached=%v err=%v, want hit", cached, err)
	}
	if calls != 1 {
		t.Errorf("expected 1 upstream call, got %d", calls)
	}
}

func TestDoHitCoalescedWaiterIsMiss(t *testing.T) {
	c := New(time.Hour, 0)
	calls := 0
	fn := func() (*dns.Msg, error) {
		calls++
		time.Sleep(20 * time.Millisecond)
		return mkMsg("a.test", 60), nil
	}
	var cacheds []bool
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, cached, _ := c.DoHit(context.Background(), Key{Name: "k"}, fn)
			mu.Lock()
			cacheds = append(cacheds, cached)
			mu.Unlock()
		}()
	}
	wg.Wait()
	for _, cached := range cacheds {
		if cached {
			t.Error("coalesced waiter reported as cache hit, want miss (it waited out the upstream fetch)")
		}
	}
	if calls != 1 {
		t.Errorf("expected 1 upstream call, got %d", calls)
	}
}

func TestEvictLeastRecentlyUsed(t *testing.T) {
	c := New(time.Hour, 2)
	c.Set(Key{Name: "k1"}, mkMsg("a.test", 60))
	c.Set(Key{Name: "k2"}, mkMsg("b.test", 60))
	// promote k1 to most-recently-used; hits are promoted every
	// promoteEvery-th hit, so hit it that many times to guarantee promotion.
	for i := 0; i < promoteEvery; i++ {
		if _, ok := c.Get(Key{Name: "k1"}); !ok {
			t.Fatal("expected k1 hit")
		}
	}
	c.Set(Key{Name: "k3"}, mkMsg("c.test", 60)) // k2 is now LRU -> evicted
	if _, ok := c.Get(Key{Name: "k2"}); ok {
		t.Error("expected k2 to be evicted")
	}
	if _, ok := c.Get(Key{Name: "k1"}); !ok {
		t.Error("expected k1 to survive (it was used most recently)")
	}
	if _, ok := c.Get(Key{Name: "k3"}); !ok {
		t.Error("expected k3 present")
	}
	if c.Len() != 2 {
		t.Errorf("len = %d, want 2", c.Len())
	}
}

func TestSetPreservesHits(t *testing.T) {
	c := New(time.Hour, 0)
	k := KeyOf(mkMsg("a.test", 60))
	c.Set(k, mkMsg("a.test", 60))
	_, _ = c.Get(k)
	_, _ = c.Get(k)
	c.Set(k, mkMsg("a.test", 60)) // refresh, must keep hit count
	if got := c.items[k].hits.Load(); got != 2 {
		t.Errorf("expected refreshed entry to keep 2 hits, got %d", got)
	}
}

// Queries routed to different upstreams (Label) must not coalesce: one fetch
// would answer both partitions from a single upstream.
func TestCoalesceSeparatesUpstreamPartitions(t *testing.T) {
	c := New(time.Hour, 0)
	var calls int
	var mu sync.Mutex
	fn := func() (*dns.Msg, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		return mkMsg("a.test", 60), nil
	}
	var wg sync.WaitGroup
	for _, label := range []string{"up-a", "up-b"} {
		wg.Add(1)
		go func(label string) {
			defer wg.Done()
			_, _, _ = c.DoHit(context.Background(), Key{Name: "k", Label: label}, fn)
		}(label)
	}
	wg.Wait()
	if calls != 2 {
		t.Errorf("expected one fetch per upstream partition, got %d", calls)
	}
}

// A SERVFAIL/REFUSED answer carries no TTL: caching it would pin the failure
// and keep every client on that upstream view broken for the whole window
// (RFC 9520 §5).
func TestSetSkipsFailureRcodes(t *testing.T) {
	c := New(time.Hour, 0)
	for _, rc := range []int{dns.RcodeServerFailure, dns.RcodeRefused, dns.RcodeNotImplemented} {
		m := mkMsg("fail.test", 60)
		m.Rcode = rc
		k := KeyOf(m)
		c.Set(k, m)
		if _, ok := c.Get(k); ok {
			t.Errorf("rcode %s must not be cached", dns.RcodeToString[rc])
		}
	}
	for _, rc := range []int{dns.RcodeSuccess, dns.RcodeNameError} {
		m := mkMsg("ok.test", 60)
		m.Rcode = rc
		k := KeyOf(m)
		c.Set(k, m)
		if _, ok := c.Get(k); !ok {
			t.Errorf("rcode %s should still be cached", dns.RcodeToString[rc])
		}
	}
}

// DNS names are case-insensitive, so 0x20-mixed-case queries must share one
// entry instead of minting a cache miss (and an upstream fetch) per casing.
func TestKeyOfLowercasesName(t *testing.T) {
	upper := KeyOf(mkMsg("Example.COM", 60))
	lower := KeyOf(mkMsg("example.com", 60))
	if upper != lower {
		t.Fatalf("keys differ by case: %+v vs %+v", upper, lower)
	}
	c := New(time.Hour, 0)
	c.Set(upper, mkMsg("Example.COM", 60))
	if _, ok := c.Get(lower); !ok {
		t.Error("mixed-case lookup should hit the lowercased entry")
	}
}

// TestDoHitContendedQueuesThenSheds pins the contended inflight path: a miss
// that cannot get a slot immediately must wait for one (a burst of distinct
// names is served, not SERVFAILed) and only shed with the overload error
// after maxInflightWait — never instantly, never blocking forever.
func TestDoHitContendedQueuesThenSheds(t *testing.T) {
	sem := inflightFor("") // KeyOf leaves Label empty, so this is the partition
	fill := func() {
		for len(sem) < cap(sem) {
			sem <- struct{}{}
		}
	}
	fill()
	defer func() {
		for len(sem) > 0 {
			<-sem
		}
	}()

	// A slot frees shortly after the call: the miss must have queued for it.
	go func() {
		time.Sleep(50 * time.Millisecond)
		<-sem
	}()
	c := New(0, 0)
	fetched := false
	q := mkMsg("burst.test", 60)
	if _, _, err := c.DoHit(context.Background(), KeyOf(q), func() (*dns.Msg, error) {
		fetched = true
		return q, nil
	}); err != nil {
		t.Fatalf("contended DoHit = %v, want it to wait for the freed slot", err)
	}
	if !fetched {
		t.Fatal("fetch never ran")
	}

	// Nothing frees a slot now: shed — but only after the bounded wait.
	fill()
	start := time.Now()
	if _, _, err := c.DoHit(context.Background(), KeyOf(mkMsg("shed.test", 60)), func() (*dns.Msg, error) {
		t.Error("fetch ran without an inflight slot")
		return nil, nil
	}); err == nil {
		t.Fatal("saturated DoHit = nil, want the overload error")
	}
	if el := time.Since(start); el < maxInflightWait/2 {
		t.Errorf("shed after %v, want the %v bounded wait first", el, maxInflightWait)
	}
}

// Bare negatives without SOA must not be cached (RFC 2308), and TTL-0
// records must not be cached either: both return the no-cache signal.
func TestSetSkipsBareNegativeAndZeroTTL(t *testing.T) {
	c := New(time.Hour, 0)
	bare := new(dns.Msg)
	bare.SetRcode(new(dns.Msg).SetQuestion("nx.test.", dns.TypeA), dns.RcodeNameError)
	k := KeyOf(bare)
	c.Set(k, bare)
	if _, ok := c.Get(k); ok {
		t.Error("bare negative without SOA was cached, want no-cache")
	}
	zero := mkMsg("zero.test", 0)
	kz := KeyOf(zero)
	c.Set(kz, zero)
	if _, ok := c.Get(kz); ok {
		t.Error("TTL-0 record was cached, want no-cache")
	}
}

func TestByteCapEvictsLargeAnswers(t *testing.T) {
	c := New(time.Hour, 1000)
	defer c.Stop()
	c.maxBytes = 4096
	for i := 0; i < 20; i++ {
		name := fmt.Sprintf("big%d.test", i)
		m := mkMsg(name, 60)
		m.Answer = append(m.Answer, &dns.TXT{
			Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
			Txt: []string{strings.Repeat("x", 1024)},
		})
		c.Set(KeyOf(m), m)
		if c.bytes > c.maxBytes {
			t.Fatalf("bytes = %d, cap = %d", c.bytes, c.maxBytes)
		}
	}
	if c.Len() == 0 || c.Len() >= 20 {
		t.Fatalf("entries = %d, want a bounded subset", c.Len())
	}
}

func TestKeyOfNilIsZero(t *testing.T) {
	if got := KeyOf(nil); got != (Key{}) {
		t.Fatalf("KeyOf(nil) = %+v, want zero", got)
	}
}

func TestByteAccountingReleasesOnExpiryDeleteAndPurge(t *testing.T) {
	c := New(time.Hour, 1000)
	defer c.Stop()
	c.now = func() time.Time { return time.Unix(1000, 0) }
	m := mkMsg("acct.test", 5)
	k := KeyOf(m)
	c.Set(k, m)
	if c.bytes == 0 {
		t.Fatal("bytes not recorded on Set")
	}
	c.now = func() time.Time { return time.Unix(1010, 0) }
	if _, ok := c.Get(k); ok {
		t.Fatal("expired entry served")
	}
	if c.bytes != 0 {
		t.Fatalf("bytes after lazy expiry = %d, want 0", c.bytes)
	}
	m2 := mkMsg("acct2.test", 60)
	k2 := KeyOf(m2)
	c.Set(k2, m2)
	c.Delete(k2)
	if c.bytes != 0 {
		t.Fatalf("bytes after Delete = %d, want 0", c.bytes)
	}
	c.Set(k2, m2)
	c.Purge()
	if c.bytes != 0 {
		t.Fatalf("bytes after Purge = %d, want 0", c.bytes)
	}
}
