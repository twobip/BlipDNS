package upstream

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/twobip/BlipDNS/internal/certgen"
)

type fakeResolver struct{ msg *dns.Msg }

func (f *fakeResolver) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	m := f.msg.Copy()
	m.Id = q.Id
	m.Question = q.Question
	return m, nil
}

func TestTLSSpecAndResolver(t *testing.T) {
	// tls:// defaults to port 853; explicit ports are kept; priority sorts.
	specs, err := ParseSpec("tls://9.9.9.9|2 tls://1.1.1.1:8530|1")
	if err != nil {
		t.Fatalf("ParseSpec: %v", err)
	}
	if len(specs) != 2 || specs[0].Type != "tls" || specs[0].Address != "1.1.1.1:8530" || specs[1].Address != "9.9.9.9:853" {
		t.Fatalf("specs = %+v", specs)
	}

	// Live loopback DoT exchange against a self-signed test server.
	r, _ := testDoT(t)
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	resp, err := r.Resolve(context.Background(), q)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("answers = %d, want 1", len(resp.Answer))
	}
}

// countListener counts accepted connections.
type countListener struct {
	net.Listener
	accepts *int64
}

func (l *countListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		atomic.AddInt64(l.accepts, 1)
	}
	return c, err
}

// testDoT starts a loopback DoT server answering example.com and returns a
// resolver for it plus its accepted-connection counter.
func testDoT(t *testing.T) (*TLSResolver, *int64) {
	t.Helper()
	certPEM, keyPEM, err := certgen.Generate()
	if err != nil {
		t.Fatalf("certgen: %v", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	mux := dns.NewServeMux()
	mux.HandleFunc("example.com.", func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("9.9.9.9").To4()}}
		_ = w.WriteMsg(m)
	})
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	raw, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var accepts int64
	srv := &dns.Server{Net: "tcp-tls", TLSConfig: tlsCfg, Handler: mux}
	srv.Listener = &countListener{Listener: raw, accepts: &accepts}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	r, err := FromSpec("tls://" + raw.Addr().String())
	if err != nil {
		t.Fatalf("FromSpec: %v", err)
	}
	// Self-signed: skip verification (stdlib still does the TLS handshake).
	rr := r.(*TLSResolver)
	rr.tls.TLSConfig = &tls.Config{InsecureSkipVerify: true}
	return rr, &accepts
}

func TestTLSResolverReusesConnection(t *testing.T) {
	r, accepts := testDoT(t)
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	for i := 0; i < 2; i++ {
		if _, err := r.Resolve(context.Background(), q); err != nil {
			t.Fatalf("Resolve %d: %v", i, err)
		}
	}
	if n := atomic.LoadInt64(accepts); n != 1 {
		t.Fatalf("server accepted %d connections for 2 queries, want 1 (reuse)", n)
	}
	// A server-closed idle connection redials transparently on next use.
	r.dropIdle()
	if _, err := r.Resolve(context.Background(), q); err != nil {
		t.Fatalf("Resolve after close: %v", err)
	}
	if n := atomic.LoadInt64(accepts); n != 2 {
		t.Fatalf("server accepted %d connections after redial, want 2", n)
	}
}

func TestTLSResolverServerClosedPoolRedialsOnce(t *testing.T) {
	r, accepts := testDoT(t)
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	// Fill the pool with two live connections (direct dials, no timing races).
	for i := 0; i < 2; i++ {
		c, err := dialPinnedTLS(context.Background(), r.addr, 5*time.Second, &tls.Config{InsecureSkipVerify: true}, &net.Dialer{Timeout: 5 * time.Second})
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		r.putConn(c)
	}
	// Simulate the server closing idle connections (e.g. Quad9's idle
	// timeout): the sockets die but stay pooled, exactly as on a
	// server-side close the client never observes until first use.
	r.mu.Lock()
	if len(r.conns) != 2 {
		r.mu.Unlock()
		t.Fatalf("pool has %d conns, want 2", len(r.conns))
	}
	for _, c := range r.conns {
		_ = c.Close()
	}
	r.mu.Unlock()
	base := atomic.LoadInt64(accepts)
	// Must succeed: the first dead pop drains the pool and the retry dials
	// fresh. Without the drain the retry pops the second dead conn and the
	// query fails with EOF.
	if _, err := r.Resolve(context.Background(), q); err != nil {
		t.Fatalf("Resolve over server-closed pool: %v", err)
	}
	if n := atomic.LoadInt64(accepts); n != base+1 {
		t.Fatalf("server accepted %d extra connections, want exactly 1 redial", n-base)
	}
}

func TestErrUpstreamStripsEphemeralSocket(t *testing.T) {
	// Address labeling + stripping combined: the ephemeral local socket is
	// removed so identical failures share one message.
	got := errUpstream("127.0.0.1:1", &simpleErr{"read udp 127.0.0.1:50791->127.0.0.1:1: read: connection refused"}).Error()
	if got != "127.0.0.1:1: read: connection refused" {
		t.Errorf("errUpstream = %q, want %q", got, "127.0.0.1:1: read: connection refused")
	}
	// IPv6 local sockets are stripped too.
	got = errUpstream("[::1]:53", &simpleErr{"read udp [::1]:45000->[::1]:53: i/o timeout"}).Error()
	if got != "[::1]:53: i/o timeout" {
		t.Errorf("errUpstream ipv6 = %q, want %q", got, "[::1]:53: i/o timeout")
	}
	// Dial errors have no local socket; the message already names the
	// address, so no duplicate label is added.
	got = errUpstream("1.1.1.1:53", &simpleErr{"dial tcp 1.1.1.1:53: connect: network is unreachable"}).Error()
	if got != "dial tcp 1.1.1.1:53: connect: network is unreachable" {
		t.Errorf("errUpstream dial = %q", got)
	}
	// Non-network errors pass through with just the address label.
	if got := errUpstream("https://1.1.1.1/dns-query", &simpleErr{"doh: upstream returned 500"}).Error(); got != "https://1.1.1.1/dns-query: doh: upstream returned 500" {
		t.Errorf("errUpstream doh = %q", got)
	}
	// Wrapped DoH transport errors (*url.Error) keep the endpoint but lose
	// the local socket, so every reset from one endpoint groups into one row.
	urlErr := &url.Error{Op: "Post", URL: "https://dns.quad9.net/dns-query", Err: &simpleErr{"read tcp 10.0.0.5:52611->9.9.9.9:853: read: connection reset by peer"}}
	if got := errUpstream("https://dns.quad9.net/dns-query", urlErr).Error(); got != `Post "https://dns.quad9.net/dns-query": 9.9.9.9:853: read: connection reset by peer` {
		t.Errorf("errUpstream url = %q", got)
	}
}

// timeoutErr is a minimal net.Error with Timeout() = true, the shape
// upstreamErrText classifies on.
type timeoutErr struct{ msg string }

func (e *timeoutErr) Error() string   { return e.msg }
func (e *timeoutErr) Timeout() bool   { return true }
func (e *timeoutErr) Temporary() bool { return false }

func TestErrUpstreamKeepsChain(t *testing.T) {
	// The wrapper must not flatten the error chain: dnsserver's timeout
	// rendering ("timeout talking to X") classifies via errors.As/Is on the
	// original error.
	err := errUpstream("9.9.9.9:853", &timeoutErr{msg: "read tcp 10.0.0.5:52611->9.9.9.9:853: i/o timeout"})
	if err.Error() != "9.9.9.9:853: i/o timeout" {
		t.Errorf("message = %q, want stripped socket", err.Error())
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Errorf("errors.As did not reach the timeout error through the wrapper: %v", err)
	}
}

// errResolver always fails with its own error.
type errResolver struct{ err error }

func (r errResolver) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, error) { return nil, r.err }

func TestMultiResolverReportsFirstFailure(t *testing.T) {
	// With every resolver down, the reported error must be the first
	// (highest-priority) failure, not whichever was tried last.
	m := NewMulti(errResolver{err: &simpleErr{"primary down"}}, errResolver{err: &simpleErr{"backup down"}})
	q := new(dns.Msg)
	q.SetQuestion("a.test.", dns.TypeA)
	_, err := m.Resolve(context.Background(), q)
	if err == nil || err.Error() != "primary down" {
		t.Fatalf("err = %v, want the first-tried resolver's failure", err)
	}
}

func TestMultiResolverAllDownConcurrent(t *testing.T) {
	// The all-down path resets the cooldown stamps on the hot path's slice;
	// hammer it concurrently so -race catches any unsynchronized swap.
	m := NewMulti(errResolver{err: &errBoom{}}, errResolver{err: &errBoom{}})
	q := new(dns.Msg)
	q.SetQuestion("a.test.", dns.TypeA)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if _, err := m.Resolve(context.Background(), q); err == nil {
					t.Error("expected error from an all-down rotation")
				}
			}
		}()
	}
	wg.Wait()
}

// TestDoHResolveLabelsEndpoint verifies DoH failures name the endpoint, so the
// errors page shows which upstream returned the status (e.g. Quad9 403s).
func TestDoHResolveLabelsEndpoint(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer ts.Close()
	r := NewDoH(ts.URL+"/dns-query", time.Second)
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	_, err := r.Resolve(context.Background(), q)
	if err == nil {
		t.Fatal("expected 403 error, got nil")
	}
	if !strings.Contains(err.Error(), ts.URL+"/dns-query") || !strings.Contains(err.Error(), "403") {
		t.Errorf("DoH error = %q, want endpoint and 403", err.Error())
	}
}

type simpleErr struct{ msg string }

func (e *simpleErr) Error() string { return e.msg }

func TestFromSpec(t *testing.T) {
	r, err := FromSpec("udp://1.1.1.1:53 https://8.8.8.8/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.(*MultiResolver); !ok {
		t.Errorf("expected MultiResolver, got %T", r)
	}
	if _, err := FromSpec("garbage://x"); err == nil {
		t.Error("expected error for bad spec")
	}
}

func TestMultiFailover(t *testing.T) {
	ok := &fakeResolver{msg: new(dns.Msg)}
	fail := failResolver{}
	m := NewMulti(fail, ok)
	q := new(dns.Msg)
	q.SetQuestion("a.test.", dns.TypeA)
	resp, err := m.Resolve(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil {
		t.Fatal("expected response from second resolver")
	}
}

type failResolver struct{}

func (failResolver) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	return nil, errBoom{}
}

type errBoom struct{}

func (errBoom) Error() string { return "boom" }

func TestDoHURLSpec(t *testing.T) {
	r, err := FromSpec("doh://dns.google/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.(*DoHResolver); !ok {
		t.Errorf("expected DoHResolver, got %T", r)
	}
}

func TestParseSpec(t *testing.T) {
	got, err := ParseSpec("udp://8.8.8.8:53|2 https://1.1.1.1/dns-query|1")
	if err != nil {
		t.Fatal(err)
	}
	want := []Spec{
		{Type: "doh", Address: "1.1.1.1/dns-query", Priority: 1},
		{Type: "udp", Address: "8.8.8.8:53", Priority: 2},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d specs, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("spec[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestParseSpecPositionalPriority(t *testing.T) {
	got, err := ParseSpec("udp://1.1.1.1:53 udp://8.8.8.8:53")
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Address != "1.1.1.1:53" || got[0].Priority != 1 {
		t.Errorf("first spec = %+v, want priority 1", got[0])
	}
	if got[1].Address != "8.8.8.8:53" || got[1].Priority != 2 {
		t.Errorf("second spec = %+v, want priority 2", got[1])
	}
}

func TestParseSpecNoTrailingPrioritySuffix(t *testing.T) {
	got, err := ParseSpec("https://1.1.1.1/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Type != "doh" || got[0].Address != "1.1.1.1/dns-query" {
		t.Errorf("unexpected parse: %+v", got)
	}
}

func TestParseSpecDefaultUDPPort(t *testing.T) {
	got, err := ParseSpec("udp://192.168.30.221|1 udp://8.8.8.8:53 udp://[::1]|2")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.168.30.221:53", "8.8.8.8:53", "[::1]:53"}
	if len(got) != len(want) {
		t.Fatalf("got %d specs, want %d", len(got), len(want))
	}
	for i, w := range want {
		if got[i].Address != w {
			t.Errorf("spec[%d].Address = %q, want %q", i, got[i].Address, w)
		}
	}
}

func TestParseSpecBareUDPAssumption(t *testing.T) {
	got, err := ParseSpec("192.168.30.221 9.9.9.9:53 https://dns.mullvad.net/dns-query [::1]")
	if err != nil {
		t.Fatal(err)
	}
	want := []Spec{
		{Type: "udp", Address: "192.168.30.221:53", Priority: 1},
		{Type: "udp", Address: "9.9.9.9:53", Priority: 2},
		{Type: "doh", Address: "dns.mullvad.net/dns-query", Priority: 3},
		{Type: "udp", Address: "[::1]:53", Priority: 4},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d specs, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("spec[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestParseSpecRejectsAmbiguousBareHost(t *testing.T) {
	_, err := ParseSpec("dns.google")
	if err == nil {
		t.Fatal("bare hostname without a port or scheme should be rejected")
	}
}

// TestNewPoolDisabledRoutes verifies a disabled route is kept in the config
// (readback) but never matches queries, and is exempt from validation (so the
// default local-ptr rule can exist with no server picked yet).
func TestNewPoolDisabledRoutes(t *testing.T) {
	servers := []UpstreamServer{{Name: "local", Address: "udp://192.168.30.221", Priority: 0}}
	p, err := NewPool(servers, []UpstreamRoute{
		{Name: "local-ptr", QnameSuffix: ".in-addr.arpa.", Server: "ghost", Disabled: true},
		{Name: "corp", QnameSuffix: ".corp.", Server: "local"},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	if r := p.Match("4.30.168.192.in-addr.arpa.", net.IPv4(192, 168, 1, 10)); r != nil {
		t.Errorf("disabled route matched: %v", r)
	}
	if r := p.Match("host.corp.", net.IPv4(192, 168, 1, 10)); r == nil {
		t.Error("enabled route did not match")
	}
	if got := p.Routes(); len(got) != 2 || !got[0].Disabled {
		t.Errorf("routes readback = %+v, want disabled route preserved", got)
	}
}

func TestFromSpecPriorityOrder(t *testing.T) {
	r, err := FromSpec("udp://8.8.8.8:53|2 udp://1.1.1.1:53|1")
	if err != nil {
		t.Fatal(err)
	}
	m, ok := r.(*MultiResolver)
	if !ok {
		t.Fatalf("expected MultiResolver, got %T", r)
	}
	if got := m.resolvers[0].(*UDPResolver).addr; got != "1.1.1.1:53" {
		t.Errorf("priority 1 resolver = %s, want 1.1.1.1:53", got)
	}
	if got := m.resolvers[1].(*UDPResolver).addr; got != "8.8.8.8:53" {
		t.Errorf("priority 2 resolver = %s, want 8.8.8.8:53", got)
	}
}

// countFailResolver records calls and fails a set number of times.
type countFailResolver struct {
	fail    int // fail the first N calls, then succeed
	calls   int
	resp    *dns.Msg
	succeed bool
}

func (c *countFailResolver) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	c.calls++
	if c.calls <= c.fail {
		return nil, errBoom{}
	}
	c.succeed = true
	return c.resp.Copy(), nil
}

func TestMultiFailoverBreaker(t *testing.T) {
	// Cooldown trips after 3 consecutive transport failures; the failed
	// resolver is then skipped while in cooldown.
	down := &countFailResolver{fail: 100, resp: new(dns.Msg)}
	ok := &fakeResolver{msg: new(dns.Msg)}
	m := NewMulti(down, ok)
	q := new(dns.Msg)
	q.SetQuestion("a.test.", dns.TypeA)
	ctx := context.Background()

	for i := 0; i < 5; i++ {
		if _, err := m.Resolve(ctx, q); err != nil {
			t.Fatalf("call %d: %v", i+1, err)
		}
	}
	// 3 consecutive failures trip the breaker; calls 4-5 skip it.
	if down.calls != 3 {
		t.Errorf("down resolver tried %d times, want 3 (circuit breaker)", down.calls)
	}
}

func TestPoolLabelFor(t *testing.T) {
	servers := []UpstreamServer{
		{Name: "DoH", Address: "https://dns.example.com/dns-query", Priority: 1},
		{Name: "Local", Address: "udp://192.168.30.1:53", Priority: 0},
	}
	p, err := NewPool(servers, []UpstreamRoute{
		{Name: "local-ptr", QnameSuffix: ".in-addr.arpa.", Server: "Local"},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	// Route match is attributed to the named server it points at.
	if r := p.Match("4.30.168.192.in-addr.arpa.", net.IPv4(192, 168, 1, 10)); r == nil {
		t.Fatal("route did not match")
	} else if got := p.LabelFor(r); got != "Local (udp://192.168.30.1:53)" {
		t.Errorf("LabelFor(route resolver) = %q", got)
	}
	// The automatic rotation is labeled with its priority>0 members.
	if got := p.LabelFor(p.Auto()); got != "auto (DoH)" {
		t.Errorf("LabelFor(auto) = %q, want auto (DoH)", got)
	}
	// Resolvers not owned by the pool (e.g. per-policy overrides) get "".
	if got := p.LabelFor(NewUDP("9.9.9.9:53", 0)); got != "" {
		t.Errorf("LabelFor(unrelated resolver) = %q, want empty", got)
	}
}

func TestPoolServerTimeout(t *testing.T) {
	servers := []UpstreamServer{
		{Name: "fast", Address: "udp://1.2.3.4:53", Priority: 1, TimeoutSec: 2},
		{Name: "slow", Address: "udp://5.6.7.8:53", Priority: 2, TimeoutSec: 0},
	}
	p, err := NewPool(servers, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	// fast: explicit 2s
	fast := p.named["fast"].(*UDPResolver)
	if fast.timeout != 2*time.Second {
		t.Errorf("fast timeout = %v, want 2s", fast.timeout)
	}
	// slow: TimeoutSec 0 -> 5s default
	slow := p.named["slow"].(*UDPResolver)
	if slow.timeout != 5*time.Second {
		t.Errorf("slow timeout = %v, want 5s default", slow.timeout)
	}
}

func TestDoHTimeout(t *testing.T) {
	servers := []UpstreamServer{
		{Name: "doh1", Address: "https://dns.example.com/dns-query", Priority: 1, TimeoutSec: 3},
	}
	p, err := NewPool(servers, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	r := p.named["doh1"].(*DoHResolver)
	if r.client.Timeout != 3*time.Second {
		t.Errorf("doh timeout = %v, want 3s", r.client.Timeout)
	}
}

func TestPoolWithBootstrap(t *testing.T) {
	servers := []UpstreamServer{
		{Name: "doh", Address: "https://dns.example.com/dns-query", Priority: 1},
	}
	bootstrap := []UpstreamServer{
		{Address: "https://1.1.1.1/dns-query"},
		{Address: "8.8.8.8"},
	}
	p, err := NewPoolWithBootstrap(servers, nil, "", bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p.Bootstrap(), bootstrap) {
		t.Errorf("pool.Bootstrap() = %+v, want %+v", p.Bootstrap(), bootstrap)
	}
	r := p.named["doh"].(*DoHResolver)
	if r.bootstrap == nil {
		t.Fatal("DoH resolver missing bootstrap resolver")
	}
	if tr, ok := r.client.Transport.(*http.Transport); !ok || tr.DialContext == nil {
		t.Error("DoH transport must use a bootstrap DialContext")
	}
	// A bad bootstrap spec is rejected at pool build time.
	if _, err := NewPoolWithBootstrap(servers, nil, "", []UpstreamServer{{Address: "wibble://x"}}); err == nil {
		t.Error("invalid bootstrap spec accepted")
	}
	// Empty bootstrap keeps historical behavior (system resolver dialing).
	p2, err := NewPoolWithBootstrap(servers, nil, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	r2 := p2.named["doh"].(*DoHResolver)
	if r2.bootstrap != nil {
		t.Error("nil bootstrap should leave no bootstrap resolver")
	}
	if tr, ok := r2.client.Transport.(*http.Transport); ok && tr.DialContext == nil {
		t.Error("nil bootstrap should still install the validating guard DialContext")
	}
}

// stubBootstrapResolver answers A/AAAA for a fixed host so a DoH endpoint can
// be reached over the loopback without touching the real system resolver.
type stubBootstrapResolver struct {
	host  string
	ips   []net.IP
	mu    sync.Mutex
	asked []string
}

func (s *stubBootstrapResolver) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetReply(q)
	if len(q.Question) != 1 {
		return m, nil
	}
	s.mu.Lock()
	s.asked = append(s.asked, q.Question[0].Name)
	s.mu.Unlock()
	if q.Question[0].Name != dns.Fqdn(s.host) {
		return m, nil
	}
	hdr := dns.RR_Header{Name: q.Question[0].Name, Rrtype: q.Question[0].Qtype, Class: dns.ClassINET, Ttl: 60}
	for _, ip := range s.ips {
		switch q.Question[0].Qtype {
		case dns.TypeA:
			if ip.To4() != nil {
				m.Answer = append(m.Answer, &dns.A{Hdr: hdr, A: ip.To4()})
			}
		case dns.TypeAAAA:
			if ip.To4() == nil {
				m.Answer = append(m.Answer, &dns.AAAA{Hdr: hdr, AAAA: ip})
			}
		}
	}
	return m, nil
}

func TestDoHBootstrapResolve(t *testing.T) {
	clearBootstrapCache()
	// A plain-HTTP DoH endpoint ("doh.test:PORT"): TLS is not involved, so the
	// only hostname handling that must happen is the bootstrap resolution.
	done := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if err := q.Unpack(b); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		m := new(dns.Msg)
		m.SetReply(q)
		m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("1.2.3.4")})
		out, _ := m.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(out)
		close(done)
	}))
	defer ts.Close()
	_, port, _ := net.SplitHostPort(ts.Listener.Addr().String())

	bs := &stubBootstrapResolver{host: "doh.test", ips: []net.IP{net.ParseIP("127.0.0.1")}}
	r := NewDoHWithBootstrap("http://doh.test:"+port+"/dns-query", 2*time.Second, bs)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	resp, err := r.Resolve(context.Background(), q)
	if err != nil {
		t.Fatalf("resolve via bootstrap: %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("DoH endpoint never reached")
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("answers = %+v", resp.Answer)
	}
	if a := resp.Answer[0].(*dns.A); !a.A.Equal(net.ParseIP("1.2.3.4")) {
		t.Errorf("answer A = %v, want 1.2.3.4", a.A)
	}
	// The bootstrap resolver must have been queried for the endpoint hostname.
	bs.mu.Lock()
	defer bs.mu.Unlock()
	found := false
	for _, n := range bs.asked {
		if n == dns.Fqdn("doh.test") {
			found = true
		}
	}
	if !found {
		t.Errorf("bootstrap was never asked to resolve the DoH host; asked = %v", bs.asked)
	}
}

// Literal link-local/metadata targets are refused when the spec is parsed, so a
// bad config or a pushed upstream fails where the operator can see it.
func TestParseSpecRejectsLinkLocal(t *testing.T) {
	for _, spec := range []string{
		"udp://169.254.169.254:53",
		"udp://169.254.169.254",
		"https://169.254.169.254/dns-query",
		"tls://[fe80::1]:853",
		"udp://100.64.0.1:53",
		"https://100.100.100.200/dns-query",
	} {
		if _, err := ParseSpec(spec); err == nil {
			t.Errorf("ParseSpec(%q) accepted a link-local/metadata address", spec)
		}
	}
	// LAN, loopback and public upstreams stay allowed: forwarding to a local
	// or internal resolver is a normal deployment, not an attack.
	for _, spec := range []string{
		"udp://192.168.30.1:53",
		"udp://127.0.0.1:5353",
		"https://dns.google/dns-query",
	} {
		if _, err := ParseSpec(spec); err != nil {
			t.Errorf("ParseSpec(%q) = %v, want accepted", spec, err)
		}
	}
}

// The dial-time guard covers names (metadata service, DNS rebinding) that only
// resolve into link-local space after the fact.
func TestBlockedUpstreamIP(t *testing.T) {
	blocked := []string{"169.254.169.254", "fe80::1", "0.0.0.0", "::", "100.64.0.1", "100.100.100.200"}
	for _, s := range blocked {
		if !blockedUpstreamIP(net.ParseIP(s)) {
			t.Errorf("%s should be blocked as an upstream target", s)
		}
	}
	allowed := []string{"1.1.1.1", "192.168.30.1", "127.0.0.1", "::1", "2001:4860:4860::8888"}
	for _, s := range allowed {
		if blockedUpstreamIP(net.ParseIP(s)) {
			t.Errorf("%s should stay allowed as an upstream target", s)
		}
	}
}

// URL userinfo (user@host) must be rejected at parse time: it defeats the
// spec-time host check and would be sent as a Basic-auth header.
func TestParseSpecRejectsUserinfo(t *testing.T) {
	for _, spec := range []string{
		"https://x@169.254.169.254/latest/meta-data/",
		"https://evil.com@127.0.0.1/",
		"udp://user@9.9.9.9:53",
		"tls://user@9.9.9.9:853",
	} {
		if _, err := ParseSpec(spec); err == nil {
			t.Errorf("ParseSpec(%q) accepted userinfo in an upstream address", spec)
		}
	}
	// Sanity: the same targets without userinfo keep their old verdicts —
	// metadata still blocked, public/loopback still allowed.
	if _, err := ParseSpec("https://169.254.169.254/latest/meta-data/"); err == nil {
		t.Errorf("ParseSpec metadata URL without userinfo should still be blocked")
	}
	if _, err := ParseSpec("https://9.9.9.9/dns-query"); err != nil {
		t.Errorf("ParseSpec(%q) = %v, want accepted", "https://9.9.9.9/dns-query", err)
	}
}

// TestPoolUnnamedServerKeepsName guards the loop-copy bug where NewPool
// synthesized fallback names into a range copy, leaving p.servers Name ""
// so LabelFor skipped unnamed servers and their cache partitions collapsed.
func TestPoolUnnamedServerKeepsName(t *testing.T) {
	p, err := NewPool([]UpstreamServer{
		{Name: "DoH", Address: "https://dns.example.com/dns-query", Priority: 1},
		{Address: "udp://192.168.30.1:53", Priority: 0},
	}, []UpstreamRoute{
		{Name: "local-ptr", QnameSuffix: ".in-addr.arpa.", Server: "server#udp://192.168.30.1:53"},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := p.servers[1].Name; got != "server#udp://192.168.30.1:53" {
		t.Fatalf("p.servers[1].Name = %q, want synthesized name", got)
	}
	if r := p.Match("4.30.168.192.in-addr.arpa.", net.IPv4(192, 168, 1, 10)); r == nil {
		t.Fatal("route did not match")
	} else if got := p.LabelFor(r); got != "server#udp://192.168.30.1:53 (udp://192.168.30.1:53)" {
		t.Errorf("LabelFor(unnamed server) = %q", got)
	}
	if got := p.LabelFor(p.Auto()); got != "auto (DoH)" {
		t.Errorf("LabelFor(auto) = %q", got)
	}
}

func TestEncrypted(t *testing.T) {
	udp := NewUDP("127.0.0.1:53", 0)
	dot := NewTLS("1.1.1.1:853", 0)
	doh := NewDoH("https://1.1.1.1/dns-query", 0)
	if Encrypted(udp) {
		t.Error("UDP is plaintext")
	}
	if !Encrypted(dot) || !Encrypted(doh) {
		t.Error("DoT/DoH must report encrypted")
	}
	if !Encrypted(NewMulti(dot, doh)) {
		t.Error("all-encrypted multi must report encrypted")
	}
	if Encrypted(NewMulti(dot, udp)) {
		t.Error("mixed multi must stay plaintext")
	}
	if Encrypted(NewMulti()) {
		t.Error("empty multi must stay plaintext")
	}
	if Encrypted(&fakeResolver{}) {
		t.Error("unknown resolvers default to plaintext")
	}
}

func TestUDPPresplitAndHostnameCache(t *testing.T) {
	t.Cleanup(clearBootstrapCache)
	r := NewUDP("127.0.0.1:53", 0)
	if r.literal == nil || r.port != "53" || r.host != "127.0.0.1" {
		t.Fatalf("presplit = %+v, want literal 127.0.0.1:53", r)
	}
	if port, _, err := r.pinned(context.Background()); err != nil || port != "53" {
		t.Fatalf("pinned() = %q, %v, want 53, nil", port, err)
	}
	_, port, ips, err := pinnedIPs(context.Background(), "localhost:53")
	if err != nil || len(ips) == 0 || port != "53" {
		t.Fatalf("pinnedIPs(localhost) = %v, %v, %v", port, ips, err)
	}
	if _, ok := bootstrapCacheGet("classic:localhost"); !ok {
		t.Fatal("hostname result not cached")
	}
	if _, _, ips2, err := pinnedIPs(context.Background(), "localhost:53"); err != nil || len(ips2) == 0 {
		t.Fatalf("cached pinnedIPs(localhost) = %v, %v", ips2, err)
	}
}

func TestPinnedGuardrails(t *testing.T) {
	t.Cleanup(clearBootstrapCache)
	if _, _, err := NewUDP("169.254.169.254:53", 0).pinned(context.Background()); err == nil {
		t.Fatal("link-local literal must fail closed")
	}
	if _, _, err := NewUDP("bogus-no-port", 0).pinned(context.Background()); err == nil {
		t.Fatal("unparseable addr must fail closed")
	}
	if _, _, err := (&UDPResolver{}).pinned(context.Background()); err == nil {
		t.Fatal("zero resolver must fail closed")
	}
	// All-cached-blocked must fall through to a fresh lookup (which fails
	// for .invalid) instead of serving an empty set.
	bootstrapCachePut("classic:evil.invalid", []net.IP{net.ParseIP("169.254.169.254")}, time.Minute)
	if _, _, _, err := pinnedIPs(context.Background(), "evil.invalid:53"); err == nil {
		t.Fatal("all-blocked cache must fall through and fail closed")
	}
}

// TestPooledUDPConnRejectedAfterIPChange proves a pooled socket is not
// reused once the upstream hostname resolves to a different address. The
// pool is keyed by nothing, so without this check a dial made before a DNS
// change keeps answering from the old IP until the pool is replaced.
func TestPooledUDPConnRejectedAfterIPChange(t *testing.T) {
	r := &UDPResolver{timeout: time.Second}
	port := "53"
	stale := net.ParseIP("127.0.0.1")
	fresh := net.ParseIP("127.0.0.2")

	conn, err := dialPinnedUDPWithIPs(context.Background(), port, []net.IP{stale}, time.Second)
	if err != nil {
		t.Fatalf("dial stale: %v", err)
	}
	r.conns = append(r.conns, &dns.Conn{Conn: conn})
	defer func() {
		for _, c := range r.conns {
			_ = c.Close()
		}
	}()

	got, err := r.getConnWithIPs(context.Background(), port, []net.IP{fresh})
	if err != nil {
		t.Fatalf("getConnWithIPs: %v", err)
	}
	ua, ok := got.RemoteAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("RemoteAddr type %T, want *net.UDPAddr", got.RemoteAddr())
	}
	if !ua.IP.Equal(fresh) {
		t.Fatalf("reused a pooled conn aimed at %v after the upstream moved to %v", ua.IP, fresh)
	}
	// The rejected socket must be closed, not leaked, and the pool drained.
	if err := conn.SetDeadline(time.Now()); err == nil {
		t.Error("stale pooled conn was not closed")
	}
}

// TestPooledUDPConnReusedWhenIPUnchanged is the positive half of the
// freshness check: a socket that still points at a resolved address must be
// handed back. Without it, "skip everything" would pass the rejection test.
func TestPooledUDPConnReusedWhenIPUnchanged(t *testing.T) {
	r := &UDPResolver{timeout: time.Second}
	ip := net.ParseIP("127.0.0.1")
	conn, err := dialPinnedUDPWithIPs(context.Background(), "53", []net.IP{ip}, time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	pooled := &dns.Conn{Conn: conn}
	r.conns = append(r.conns, pooled)
	defer func() { _ = conn.Close() }()

	got, err := r.getConnWithIPs(context.Background(), "53", []net.IP{ip})
	if err != nil {
		t.Fatalf("getConnWithIPs: %v", err)
	}
	if got != pooled {
		t.Fatal("a pooled conn aimed at the resolved address was not reused")
	}
}

func TestRouteTiePrefersLongerCIDR(t *testing.T) {
	servers := []UpstreamServer{
		{Name: "public", Address: "udp://192.0.2.1:53", Priority: 0},
		{Name: "internal", Address: "udp://192.0.2.2:53", Priority: 0},
	}
	p, err := NewPool(servers, []UpstreamRoute{
		{Name: "catch-all", QnameSuffix: ".corp.", Server: "public"},
		{Name: "lan", QnameSuffix: ".corp.", ClientCIDR: "10.0.0.0/8", Server: "internal"},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := p.LabelFor(p.Match("host.corp.", net.IPv4(10, 1, 2, 3))); got != "internal (udp://192.0.2.2:53)" {
		t.Fatalf("internal client route = %q, want internal", got)
	}
	if got := p.LabelFor(p.Match("host.corp.", net.IPv4(203, 0, 113, 9))); got != "public (udp://192.0.2.1:53)" {
		t.Fatalf("public client route = %q, want public", got)
	}
}
