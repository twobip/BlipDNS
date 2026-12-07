package dnsserver

import (
	"net"
	"testing"
)

// testRLKey builds the limiter key for a literal address.
func testRLKey(s string) rlKey { return rateLimitKey(net.ParseIP(s)) }

// TestRateLimiterRefusalsByClient covers the dashboard's refused-queries
// breakdown: denied queries are tallied per client, only clients with
// refusals are listed, order is worst-first, and the top-n cap holds.
func TestRateLimiterRefusalsByClient(t *testing.T) {
	rl := newRateLimiter()
	rl.set(1, 2) // 1 qps, burst 2: the third immediate query is refused

	for i := 0; i < 7; i++ { // 2 allowed, 5 refused
		rl.allow(testRLKey("10.0.0.1"))
	}
	for i := 0; i < 4; i++ { // 2 allowed, 2 refused
		rl.allow(testRLKey("10.0.0.2"))
	}
	for i := 0; i < 2; i++ { // 2 allowed, none refused
		rl.allow(testRLKey("10.0.0.3"))
	}

	got := rl.refusals(10)
	if len(got) != 2 {
		t.Fatalf("refusals = %+v, want 2 entries (clients with refusals only)", got)
	}
	if got[0].Client != "10.0.0.1" || got[0].Refused != 5 {
		t.Errorf("worst client = %+v, want 10.0.0.1 with 5", got[0])
	}
	if got[1].Client != "10.0.0.2" || got[1].Refused != 2 {
		t.Errorf("second client = %+v, want 10.0.0.2 with 2", got[1])
	}
	if top := rl.refusals(1); len(top) != 1 || top[0].Client != "10.0.0.1" {
		t.Errorf("top-1 = %+v, want just 10.0.0.1", top)
	}

	// Re-applying the limit resets buckets, and with them the breakdown.
	rl.set(1, 2)
	if got := rl.refusals(10); len(got) != 0 {
		t.Errorf("refusals after set() = %+v, want none", got)
	}
}

// TestRateLimitOffWhenDisabledAtBoot proves an explicit rate_limit_qps: 0
// takes the documented lock-free fast path. New only seeded the limiter for
// a positive QPS, so 0 left off=false and every query paid the bucket key
// and three atomic loads for nothing.
func TestRateLimitOffWhenDisabledAtBoot(t *testing.T) {
	srv, err := New(Config{
		DNSAddr:         "127.0.0.1:0",
		Upstream:        "udp://127.0.0.1:53",
		AllowedNetworks: []string{"127.0.0.1/32"},
		RateLimitQPS:    0,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.cache.Stop()
	if !srv.rl.off.Load() {
		t.Fatal("rate_limit_qps: 0 left the limiter enabled; want the off fast path")
	}
	if got := srv.rl.qps(); got != 0 {
		t.Fatalf("qps = %d, want 0", got)
	}
}

// TestRateLimitKeyNoAlloc proves the bucket key is allocation-free: it is
// built on every query while the limiter is enabled (the stock default), so
// a per-query string allocation is a per-query cost for every deployment.
func TestRateLimitKeyNoAlloc(t *testing.T) {
	for _, tc := range []struct{ name, ip string }{
		{"v4", "203.0.113.7"},
		{"v6", "2001:db8:1:2:3:4:5:6"},
		{"v4-in-v6", "::ffff:203.0.113.7"},
	} {
		ip := net.ParseIP(tc.ip)
		if n := testing.AllocsPerRun(100, func() { _ = rateLimitKey(ip) }); n != 0 {
			t.Errorf("%s: rateLimitKey allocs = %v, want 0", tc.name, n)
		}
	}
}

// TestNewClampsRateLimit proves an out-of-range rate_limit_qps in the config
// clamps to the ceiling instead of refusing to start. config.Load rejects
// negatives but not oversized values, so a typo must not become a bootloop
// on upgrade (the runtime API keeps rejecting them: that is a push, not a
// startup).
func TestNewClampsRateLimit(t *testing.T) {
	srv, err := New(Config{
		DNSAddr:         "127.0.0.1:0",
		Upstream:        "udp://127.0.0.1:53",
		AllowedNetworks: []string{"127.0.0.1/32"},
		RateLimitQPS:    maxRateLimitQPS * 10,
		RateLimitBurst:  maxRateLimitBurst * 10,
	})
	if err != nil {
		t.Fatalf("New with an oversized rate limit: %v (want a clamp, not a refusal)", err)
	}
	defer srv.cache.Stop()
	if got := srv.rl.qps(); got != maxRateLimitQPS {
		t.Fatalf("qps = %d, want clamped to %d", got, maxRateLimitQPS)
	}
	if got := int(srv.rl.burstVal.Load()); got != maxRateLimitBurst {
		t.Fatalf("burst = %d, want clamped to %d", got, maxRateLimitBurst)
	}
}

// TestRateLimitKeySemantics pins the bucket grouping the [16]byte key
// encodes: one IPv6 /64 shares a bucket, distinct /64s do not, and a
// v4-mapped address is the same client as its v4 form. A wrong mask width
// (e.g. copying all 16 bytes) would be silent without this.
func TestRateLimitKeySemantics(t *testing.T) {
	k := func(s string) rlKey { return rateLimitKey(net.ParseIP(s)) }
	if k("2001:db8:1:2:aaaa::1") != k("2001:db8:1:2:bbbb::2") {
		t.Error("two hosts in one /64 must share a bucket")
	}
	if k("2001:db8:1:2::1") == k("2001:db8:1:3::1") {
		t.Error("different /64s must not share a bucket")
	}
	if k("::ffff:203.0.113.7") != k("203.0.113.7") {
		t.Error("a v4-mapped address must be the same client as its v4 form")
	}
	if k("203.0.113.7") == k("203.0.113.8") {
		t.Error("distinct IPv4 clients must not share a bucket")
	}
	if rateLimitKey(nil).n != 0 {
		t.Error("nil address must produce an empty key")
	}
	if k("203.0.113.7").String() != "203.0.113.7" {
		t.Errorf("render = %q, want 203.0.113.7", k("203.0.113.7").String())
	}
	if k("2001:db8:1:2:aaaa::1").String() != "2001:db8:1:2::" {
		t.Errorf("v6 render = %q, want the masked /64", k("2001:db8:1:2:aaaa::1").String())
	}
}

// TestRateLimitAllowNoAlloc proves a permitted query is allocation-free once
// its bucket exists. The key builder is tested separately; this covers the
// bucket lookup itself, which runs on every query while limiting is on.
func TestRateLimitAllowNoAlloc(t *testing.T) {
	rl := newRateLimiter()
	rl.set(1<<20, 1<<20)
	key := testRLKey("10.0.0.1")
	if !rl.allow(key) {
		t.Fatal("first query denied")
	}
	if n := testing.AllocsPerRun(200, func() { rl.allow(key) }); n != 0 {
		t.Fatalf("allow allocs = %v, want 0", n)
	}
}

// TestNewClampZeroQPSOversizedBurst proves an unlimited config still reaches
// the lock-free fast path when its burst is also out of range. SetRateLimit
// rejects an oversized burst and New discards that error, so an unclamped
// burst left off=false and every query took the slow path.
func TestNewClampZeroQPSOversizedBurst(t *testing.T) {
	srv, err := New(Config{
		DNSAddr:         "127.0.0.1:0",
		Upstream:        "udp://127.0.0.1:53",
		AllowedNetworks: []string{"127.0.0.1/32"},
		RateLimitQPS:    0,
		RateLimitBurst:  maxRateLimitBurst * 10,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.cache.Stop()
	if !srv.rl.off.Load() {
		t.Fatalf("qps=0 with an oversized burst did not reach the off fast path (qps=%d burst=%d)",
			srv.rl.qps(), srv.rl.burstVal.Load())
	}
}
