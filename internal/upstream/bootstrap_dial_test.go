package upstream

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// multiIPBootstrap answers every A query with all configured addresses and
// every AAAA query with an empty NOERROR, so bootstrapLookupIP returns them all.
type multiIPBootstrap struct{ ips []net.IP }

func (b multiIPBootstrap) Resolve(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	resp := new(dns.Msg)
	resp.SetReply(q)
	if len(q.Question) > 0 && q.Question[0].Qtype == dns.TypeA {
		for _, ip := range b.ips {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   ip.To4(),
			})
		}
	}
	return resp, nil
}

type closeCountingConn struct {
	net.Conn
	closes *atomic.Int32
}

func (c *closeCountingConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

// The racing dials all succeed; the winner is returned and every loser's socket
// must be closed. Leaving them open leaks one fd per extra address until the
// garbage collector's finalizer runs.
func TestBootstrapDialClosesLosingConns(t *testing.T) {
	clearBootstrapCache()
	orig := bootstrapDial
	defer func() { bootstrapDial = orig }()

	var mu sync.Mutex
	var peers []net.Conn
	var counters []*atomic.Int32
	bootstrapDial = func(context.Context, *net.Dialer, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		count := &atomic.Int32{}
		mu.Lock()
		peers = append(peers, b)
		counters = append(counters, count)
		mu.Unlock()
		return &closeCountingConn{Conn: a, closes: count}, nil
	}
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		for _, p := range peers {
			_ = p.Close()
		}
	}()

	dial := bootstrapDialContext(multiIPBootstrap{ips: []net.IP{
		net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), net.ParseIP("192.0.2.3"),
	}}, time.Second)
	conn, err := dial(context.Background(), "tcp", "bootstrap-race.test:443")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if conn == nil {
		t.Fatal("dial returned a nil conn without an error")
	}

	// The racing goroutines may still be dialing when the winner returns, so
	// wait for both losers to finish and be closed; the winner must stay open.
	winner := conn.(*closeCountingConn).closes
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		var closed int32
		var winnerCloses int32
		for _, c := range counters {
			closed += c.Load()
			if c == winner {
				winnerCloses = c.Load()
			}
		}
		dialed := len(counters)
		mu.Unlock()
		if closed == 2 && dialed == 3 {
			if winnerCloses != 0 {
				t.Fatalf("winner closed %d times, want 0", winnerCloses)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("dialed=%d, losers closed=%d; want 3 dialed and 2 closed (leaked until GC)", dialed, closed)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
