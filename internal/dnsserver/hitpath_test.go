package dnsserver

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/twobip/BlipDNS/internal/blocklist"
	"github.com/twobip/BlipDNS/internal/cache"
	"github.com/twobip/BlipDNS/internal/filter"
	"github.com/twobip/BlipDNS/internal/upstream"
)

// hitUp answers with n A records owned by the query name: the common
// round-robin/CDN shape, and the worst case for per-RR chain inspection
// (every RR carries the qname).
type hitUp struct {
	n     int
	calls atomic.Int64
}

func (u *hitUp) Resolve(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	u.calls.Add(1)
	m := new(dns.Msg)
	m.SetReply(q)
	if len(q.Question) == 0 {
		return m, nil
	}
	name := q.Question[0].Name
	for i := 0; i < u.n; i++ {
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.IPv4(192, 0, 2, byte(i+1)),
		})
	}
	return m, nil
}

// hitServer builds the realistic hit-path fixture: one client policy, a
// 1000-entry global blocklist, empty local records.
func hitServer(tb testing.TB, nrr int) (*Server, *hitUp) {
	tb.Helper()
	store := filter.NewStore(nil)
	if err := store.SetPolicy(&filter.Policy{
		ID:       "p",
		Networks: []string{"10.0.0.0/8"},
		Block:    []string{"ads.example.com", "*.tracker.net"},
		Allow:    []string{"good.tracker.net"},
	}); err != nil {
		tb.Fatal(err)
	}
	bl := blocklist.New()
	domains := make([]string, 0, 1000)
	for i := 0; i < 1000; i++ {
		domains = append(domains, fmt.Sprintf("ads-%d.example-%d.com", i, i%7))
	}
	bl.FromDomains(domains)
	up := &hitUp{n: nrr}
	return &Server{
		cfg:   Config{Store: store, Blocklist: bl},
		cache: cache.New(0, 0),
		pool:  upstream.NewPoolWithAuto(up),
	}, up
}

func warmHit(tb testing.TB, srv *Server, up *hitUp) (*dns.Msg, net.IP) {
	tb.Helper()
	ip := net.ParseIP("10.1.2.3")
	req := new(dns.Msg)
	req.SetQuestion("www.example.com.", dns.TypeA)
	if _, _ = srv.serveInner(context.Background(), ip, "", "dns", true, req, nil); up.calls.Load() != 1 {
		tb.Fatalf("warmup upstream calls=%d, want 1", up.calls.Load())
	}
	return req, ip
}

// BenchmarkServeHit measures the served cache-hit path (no socket, no Pack).
// 1 and 8 answer records: the per-RR costs are what a multi-record answer pays.
func BenchmarkServeHit(b *testing.B) {
	for _, nrr := range []int{1, 8} {
		b.Run(fmt.Sprintf("%dRR", nrr), func(b *testing.B) {
			srv, up := hitServer(b, nrr)
			req, ip := warmHit(b, srv, up)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				out, _ := srv.serveInner(context.Background(), ip, "", "dns", true, req, nil)
				if out == nil {
					b.Fatal("nil response")
				}
			}
		})
	}
}

// TestServeHitAllocBudget pins the allocation count of a served cache hit.
// A cache hit must not pay for the miss path: the reply message is built only
// on error/block paths, and the fetch-scoped timeout is armed only on a miss.
// Budget: cache.Get's message copy (5 allocs for one A record) plus the cache
// key and renderer overhead. Regressions show up here, not in a benchmark.
func TestServeHitAllocBudget(t *testing.T) {
	srv, up := hitServer(t, 1)
	req, ip := warmHit(t, srv, up)
	got := testing.AllocsPerRun(200, func() {
		if out, _ := srv.serveInner(context.Background(), ip, "", "dns", true, req, nil); out == nil {
			t.Fatal("nil response")
		}
	})
	if got > 8 {
		t.Fatalf("cache-hit allocs = %.0f, want <= 8 (miss-path work leaked onto the hit path)", got)
	}
	if n := up.calls.Load(); n != 1 {
		t.Fatalf("upstream calls = %d after 200 hits, want 1", n)
	}
}

// blockingUp never answers until its context is done: it stands in for a
// stalled upstream so a test can prove the fetch is context-scoped.
type blockingUp struct{}

func (blockingUp) Resolve(ctx context.Context, _ *dns.Msg) (*dns.Msg, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// TestServeMissHonoursContext proves a miss aborts when the caller goes away
// instead of parking a goroutine on the fetch. The fetch-scoped timeout is
// armed on that path only, so this is the test that pins "the miss path is
// context-scoped at all": with a Background context the resolver would block
// until the test's own deadline.
func TestServeMissHonoursContext(t *testing.T) {
	srv := &Server{
		cfg:   Config{Store: filter.NewStore(nil)},
		cache: cache.New(0, 0),
		pool:  upstream.NewPoolWithAuto(blockingUp{}),
	}
	defer srv.cache.Stop()
	req := new(dns.Msg)
	req.SetQuestion("stall.example.", dns.TypeA)

	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()

	type result struct{ resp *dns.Msg }
	done := make(chan result, 1)
	go func() {
		resp, _ := srv.serveInner(ctx, net.ParseIP("10.1.2.3"), "", "dns", true, req, nil)
		done <- result{resp}
	}()
	select {
	case got := <-done:
		if got.resp == nil || got.resp.Rcode != dns.RcodeServerFailure {
			t.Fatalf("cancelled miss: resp=%v, want SERVFAIL", got.resp)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveInner blocked after the caller's context was cancelled: the fetch is not context-scoped")
	}
}

// TestServeTruncatesForClassicCallers pins the truncation that serve() keeps
// for classic callers: serveInner no longer caps, so this is the only guard
// on that block. Reverting it serves a 2000-byte TXT over UDP.
func TestServeTruncatesForClassicCallers(t *testing.T) {
	up := &recUp{txt: map[string][]string{"big.test.": {strings.Repeat("x", 2000)}}}
	srv := &Server{
		cfg:   Config{Store: filter.NewStore(nil)},
		cache: cache.New(0, 0),
		pool:  upstream.NewPoolWithAuto(up),
	}
	defer srv.cache.Stop()
	q := new(dns.Msg)
	q.SetQuestion("big.test.", dns.TypeTXT)
	q.SetEdns0(512, false)
	resp := srv.serve(context.Background(), net.ParseIP("10.0.0.1"), "", "dns", q)
	if n := resp.Len(); n > 512 {
		t.Errorf("serve() classic reply len=%d, want <=512", n)
	}
	if !resp.Truncated {
		t.Error("serve() classic reply TC=0, want 1 for an over-cap answer")
	}
}

// TestBlockedReplyEchoesRequest proves the lazily-built reply is a real
// response and not just an rcode: it must echo the id and question and carry
// RA, because a stub matches the answer to its query on those fields.
func TestBlockedReplyEchoesRequest(t *testing.T) {
	srv, _ := newTestServer(t)
	defer srv.cache.Stop()
	q := new(dns.Msg)
	q.SetQuestion("blocked.test.", dns.TypeA)
	q.Id = 0x4242
	resp := srv.serve(context.Background(), net.ParseIP("10.0.0.1"), "", "dns", q)
	if resp == nil {
		t.Fatal("nil reply")
	}
	if resp.Id != q.Id {
		t.Errorf("id = %#x, want %#x", resp.Id, q.Id)
	}
	if len(resp.Question) != 1 || resp.Question[0] != q.Question[0] {
		t.Errorf("question = %+v, want the request's", resp.Question)
	}
	if !resp.RecursionAvailable {
		t.Error("RA=0, want 1 on a locally-built reply")
	}
	if !resp.Response {
		t.Error("QR=0, want 1")
	}
}
