package dnsserver

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/twobip/BlipDNS/internal/blocklist"
	"github.com/twobip/BlipDNS/internal/cache"
	"github.com/twobip/BlipDNS/internal/control"
	"github.com/twobip/BlipDNS/internal/filter"
	"github.com/twobip/BlipDNS/internal/upstream"
)

// TestChainBlockedNinthTarget proves CNAME inspection is not truncated: a
// blocked domain hiding as the 9th (or later) CNAME target must still block
// the response instead of being served and cached.
func TestChainBlockedNinthTarget(t *testing.T) {
	m := new(dns.Msg)
	m.SetQuestion("start.example.", dns.TypeA)
	for i := 0; i < 8; i++ {
		m.Answer = append(m.Answer, &dns.CNAME{
			Hdr:    dns.RR_Header{Name: fmt.Sprintf("c%d.example.", i), Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
			Target: fmt.Sprintf("c%d.example.", i+1),
		})
	}
	m.Answer = append(m.Answer, &dns.CNAME{
		Hdr:    dns.RR_Header{Name: "c8.example.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
		Target: "blocked.example.",
	})
	blocked := map[string]bool{"blocked.example": true}
	if !chainBlocked(m, func(target string) bool {
		name := dns.Fqdn(target)
		// normalize trailing dot for the map lookup
		if len(name) > 0 && name[len(name)-1] == '.' {
			name = name[:len(name)-1]
		}
		return blocked[name]
	}) {
		t.Fatal("9th CNAME target evaded chain inspection")
	}
}

// TestChainBlockedOverlongFailsClosed proves absurd chains fail closed rather
// than being silently allowed.
func TestChainBlockedOverlongFailsClosed(t *testing.T) {
	m := new(dns.Msg)
	m.SetQuestion("start.example.", dns.TypeA)
	for i := 0; i < maxChainInspect+10; i++ {
		m.Answer = append(m.Answer, &dns.CNAME{
			Hdr:    dns.RR_Header{Name: fmt.Sprintf("c%d.example.", i), Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
			Target: fmt.Sprintf("c%d.example.", i+1),
		})
	}
	if !chainBlocked(m, func(string) bool { return false }) {
		t.Fatal("over-long CNAME chain was allowed instead of failing closed")
	}
}

// TestInspectChainAttribution proves the fused walk classifies once and
// returns the first blocked target with its action (the old two-pass
// chainBlocked+findBlockedTarget did two full evaluations per response).
func TestInspectChainAttribution(t *testing.T) {
	m := new(dns.Msg)
	m.SetQuestion("start.example.", dns.TypeA)
	m.Answer = append(m.Answer, &dns.CNAME{
		Hdr:    dns.RR_Header{Name: "start.example.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
		Target: "blocked.example.",
	})
	calls := 0
	blocked, target, act, src, lg := inspectChain(m, func(s string) (bool, filter.BlockAction, string, bool) {
		calls++
		if s == "blocked.example." {
			return true, filter.ActionRefused, "test", true
		}
		return false, "", "", false
	})
	if !blocked || target != "blocked.example" || act != filter.ActionRefused || src != "test" || !lg {
		t.Fatalf("inspectChain = %v %q %q %q %v, want attribution to blocked.example", blocked, target, act, src, lg)
	}
	if calls != 1 {
		t.Fatalf("classify calls = %d, want 1 (single walk)", calls)
	}
	// Over-long chains fail closed with an empty target (caller attributes
	// those to the qname).
	big := new(dns.Msg)
	big.SetQuestion("start.example.", dns.TypeA)
	for i := 0; i < maxChainInspect+10; i++ {
		big.Answer = append(big.Answer, &dns.CNAME{
			Hdr:    dns.RR_Header{Name: fmt.Sprintf("c%d.example.", i), Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
			Target: fmt.Sprintf("c%d.example.", i+1),
		})
	}
	if blocked, target, _, _, _ := inspectChain(big, func(string) (bool, filter.BlockAction, string, bool) {
		return false, "", "", false
	}); !blocked || target != "" {
		t.Fatalf("overlong inspectChain = %v %q, want (true, \"\")", blocked, target)
	}
}

// TestClassifyNameGlobalBlockRespectsLogOff proves a global-blocklist chain
// target inherits the matching policy's log flag instead of always logging:
// with log disabled the block still fires but must not log.
func TestClassifyNameGlobalBlockRespectsLogOff(t *testing.T) {
	for _, logOn := range []bool{false, true} {
		store := filter.NewStore(nil)
		if err := store.SetPolicy(&filter.Policy{
			ID: "p", Networks: []string{"10.0.0.0/8"}, Log: logOn,
		}); err != nil {
			t.Fatal(err)
		}
		srv := &Server{cfg: Config{Store: store, Blocklist: blocklist.New()}}
		srv.cfg.Blocklist.FromDomains([]string{"chain-target.example"})
		ok, _, src, shouldLog := srv.classifyName(net.ParseIP("10.0.0.1"), "", "chain-target.example.", false)
		if !ok || src != "global" {
			t.Fatalf("log=%v: blocked=%v src=%q, want true/global", logOn, ok, src)
		}
		if shouldLog != logOn {
			t.Errorf("log=%v: shouldLog=%v, want %v", logOn, shouldLog, logOn)
		}
	}
}

// countClassify wraps a verdict function and counts invocations, so a test
// can prove the walk classifies each distinct name once.
func countClassify(blocked map[string]bool, calls *int) func(string) (bool, filter.BlockAction, string, bool) {
	return func(target string) (bool, filter.BlockAction, string, bool) {
		*calls++
		name := strings.TrimSuffix(target, ".")
		if blocked[name] {
			return true, filter.ActionNXDOMAIN, "policy:test", false
		}
		return false, "", "", false
	}
}

// TestInspectChainClassifiesDistinctTargetsOnce proves a multi-record answer
// does not re-classify the same owner name once per record: every RR of an A
// answer carries the qname, which the caller has already classified.
func TestInspectChainClassifiesDistinctTargetsOnce(t *testing.T) {
	m := new(dns.Msg)
	m.SetQuestion("www.example.", dns.TypeA)
	for i := 0; i < 6; i++ {
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: "www.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(192, 0, 2, byte(i+1)),
		})
	}
	calls := 0
	if blocked, _, _, _, _ := inspectChain(m, countClassify(nil, &calls)); blocked {
		t.Fatal("unblocked 6-record answer reported blocked")
	}
	if calls > 1 {
		t.Fatalf("classify calls = %d for 6 identical owners, want 1", calls)
	}
}

// TestInspectChainRepeatedTargetKeepsVerdict proves a repeated blocked target
// still yields the blocked verdict and its attribution. (It returns on the
// first occurrence; the memo only ever elides an unblocked repeat.)
func TestInspectChainRepeatedTargetKeepsVerdict(t *testing.T) {
	m := new(dns.Msg)
	m.SetQuestion("www.example.", dns.TypeA)
	for i := 0; i < 4; i++ {
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: "blocked.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(192, 0, 2, byte(i+1)),
		})
	}
	calls := 0
	blocked, target, act, src, _ := inspectChain(m, countClassify(map[string]bool{"blocked.example": true}, &calls))
	if !blocked || target != "blocked.example" || act != filter.ActionNXDOMAIN || src != "policy:test" {
		t.Fatalf("blocked=%v target=%q act=%q src=%q, want the blocked verdict", blocked, target, act, src)
	}
	if calls != 1 {
		t.Fatalf("classify calls = %d, want 1", calls)
	}
}

// TestInspectChainAlternatingTargetsClassified proves the memo is only a
// repeat-elision: a different target later in the same message is classified.
func TestInspectChainAlternatingTargetsClassified(t *testing.T) {
	m := new(dns.Msg)
	m.SetQuestion("www.example.", dns.TypeA)
	m.Answer = append(m.Answer,
		&dns.CNAME{Hdr: dns.RR_Header{Name: "www.example.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "cdn.example."},
		&dns.A{Hdr: dns.RR_Header{Name: "cdn.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 1)},
		&dns.CNAME{Hdr: dns.RR_Header{Name: "cdn.example.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "blocked.example."},
		&dns.A{Hdr: dns.RR_Header{Name: "blocked.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 2)},
	)
	calls := 0
	blocked, target, _, _, _ := inspectChain(m, countClassify(map[string]bool{"blocked.example": true}, &calls))
	if !blocked || target != "blocked.example" {
		t.Fatalf("blocked=%v target=%q, want the cname target blocked", blocked, target)
	}
	// Two distinct names in that message: cdn.example (CNAME target + A
	// owner) and blocked.example (CNAME target + A owner).
	if calls != 2 {
		t.Fatalf("classify calls = %d, want 2 distinct targets", calls)
	}
}

// ptrUp answers every PTR query with one record pointing at host.evil.test.
type ptrUp struct{}

func (ptrUp) Resolve(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetReply(q)
	if len(q.Question) > 0 {
		m.Answer = []dns.RR{&dns.PTR{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 3600},
			Ptr: "host.evil.test.",
		}}
	}
	return m, nil
}

// TestPTRTargetBlocked proves a reverse-DNS answer whose target is blocked is
// suppressed. rrTarget must carry a PTR's target into chain inspection: the
// arpa qname never appears on the blocklist, so the chain walk is the only
// place the target can be judged.
func TestPTRTargetBlocked(t *testing.T) {
	bl := blocklist.New()
	bl.FromDomains([]string{"evil.test"})
	srv := &Server{
		cfg:   Config{Store: filter.NewStore(nil), Blocklist: bl},
		cache: cache.New(0, 0),
		pool:  upstream.NewPoolWithAuto(ptrUp{}),
	}
	defer srv.cache.Stop()
	q := new(dns.Msg)
	q.SetQuestion("1.2.3.in-addr.arpa.", dns.TypePTR)
	resp, _ := srv.serveInner(context.Background(), net.ParseIP("10.0.0.1"), "", control.ProtoDNS, true, q, nil)
	if len(resp.Answer) != 0 || resp.Rcode != dns.RcodeNameError {
		t.Fatalf("PTR to blocked target: rcode=%d answers=%d, want NXDOMAIN with no answer",
			resp.Rcode, len(resp.Answer))
	}
}

// TestChainRepeatedTargetStillFailsClosed proves maxChainInspect counts every
// RR, not every classification: maxChainInspect+10 identical targets must
// still exceed the bound. Moving checked++ after the memo would let a repeated-target flood
// walk for ever.
func TestChainRepeatedTargetStillFailsClosed(t *testing.T) {
	m := new(dns.Msg)
	m.SetQuestion("start.example.", dns.TypeA)
	for i := 0; i < maxChainInspect+10; i++ {
		m.Answer = append(m.Answer, &dns.CNAME{
			Hdr:    dns.RR_Header{Name: "start.example.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
			Target: "loop.example.",
		})
	}
	calls := 0
	if blocked, _, _, _, _ := inspectChain(m, countClassify(nil, &calls)); !blocked {
		t.Fatalf("%d identical targets did not fail closed (classify calls=%d)", maxChainInspect+10, calls)
	}
	if calls > 1 {
		t.Fatalf("classify calls = %d for one repeated target, want 1", calls)
	}
}

// TestPTRCachedThenBlocked proves the fix covers the cache path, not just a
// fresh fetch: a PTR answer served while its target was allowed must stop
// being served once the target is blocklisted. The qname (arpa) never
// matches, so this relies on the post-hit chain re-inspection plus the PTR
// case in rrTarget.
func TestPTRCachedThenBlocked(t *testing.T) {
	bl := blocklist.New()
	srv := &Server{
		cfg:   Config{Store: filter.NewStore(nil), Blocklist: bl},
		cache: cache.New(0, 0),
		pool:  upstream.NewPoolWithAuto(ptrUp{}),
	}
	defer srv.cache.Stop()
	q := new(dns.Msg)
	q.SetQuestion("1.2.3.in-addr.arpa.", dns.TypePTR)

	first, _ := srv.serveInner(context.Background(), net.ParseIP("10.0.0.1"), "", control.ProtoDNS, true, q, nil)
	if len(first.Answer) != 1 {
		t.Fatalf("precondition: answers=%d before the target was blocked, want 1", len(first.Answer))
	}
	bl.FromDomains([]string{"evil.test"})
	second, _ := srv.serveInner(context.Background(), net.ParseIP("10.0.0.1"), "", control.ProtoDNS, true, q, nil)
	if len(second.Answer) != 0 || second.Rcode != dns.RcodeNameError {
		t.Fatalf("cached PTR to a newly blocked target: rcode=%d answers=%d, want NXDOMAIN with no answer",
			second.Rcode, len(second.Answer))
	}
}
