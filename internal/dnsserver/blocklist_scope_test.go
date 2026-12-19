package dnsserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/twobip/BlipDNS/internal/blocklist"
	"github.com/twobip/BlipDNS/internal/control"
	"github.com/twobip/BlipDNS/internal/upstream"
)

func newScopeTestServer(t *testing.T) (*Server, *recUp) {
	t.Helper()
	srv, up := newTestServer(t)
	srv.rec = NewRecordStore()
	srv.cfg.Blocklist = blocklist.New()
	srv.cfg.Blocklist.FromDomains([]string{"ads.example.net"})
	return srv, up
}

func askScopeType(srv *Server, name string, ip net.IP, clientID, proto string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	return srv.serve(context.Background(), ip, clientID, proto, m)
}

func askScope(srv *Server, name string, ip net.IP, clientID, proto string) *dns.Msg {
	return askScopeType(srv, name, ip, clientID, proto, dns.TypeA)
}

func TestBlocklistScopeAllDevicesDefault(t *testing.T) {
	srv, _ := newScopeTestServer(t)
	resp := askScope(srv, "ads.example.net.", net.IPv4(10, 0, 0, 5), "", "dns")
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("default scope rcode = %d, want NXDOMAIN", resp.Rcode)
	}
	if err := srv.SetBlocklistScope(control.BlocklistScope{}); err != nil {
		t.Fatal(err)
	}
	resp = askScope(srv, "ads.example.net.", net.IPv4(10, 0, 0, 5), "", "dns")
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("explicit empty scope rcode = %d, want NXDOMAIN", resp.Rcode)
	}
}

func TestBlocklistScopeModes(t *testing.T) {
	srv, up := newScopeTestServer(t)
	mustGroups(t, srv.rec, []control.ClientGroup{
		{ID: "kids", Networks: []string{"192.168.1.0/24"}},
		{ID: "guest", Networks: []string{"192.168.2.0/24"}},
	})
	kids := net.IPv4(192, 168, 1, 5)
	guest := net.IPv4(192, 168, 2, 5)
	ungrouped := net.IPv4(10, 0, 0, 5)
	blocked := func(resp *dns.Msg) bool { return resp.Rcode == dns.RcodeNameError }
	forwarded := func(resp *dns.Msg) bool { return resp.Rcode == dns.RcodeSuccess }

	if err := srv.SetBlocklistScope(control.BlocklistScope{Mode: control.BlocklistScopeAllGroups}); err != nil {
		t.Fatal(err)
	}
	if !blocked(askScope(srv, "ads.example.net.", kids, "", "dns")) {
		t.Error("all_groups: kids should be blocked")
	}
	if !blocked(askScope(srv, "ads.example.net.", guest, "", "dns")) {
		t.Error("all_groups: guest should be blocked")
	}
	up.calls = 0
	if resp := askScope(srv, "ads.example.net.", ungrouped, "", "dns"); !forwarded(resp) || up.calls != 1 {
		t.Errorf("all_groups: ungrouped rcode=%d upstream calls=%d, want forwarded", resp.Rcode, up.calls)
	}

	if err := srv.SetBlocklistScope(control.BlocklistScope{Mode: control.BlocklistScopeGroups, Groups: []string{"kids"}}); err != nil {
		t.Fatal(err)
	}
	if !blocked(askScope(srv, "ads.example.net.", kids, "", "dns")) {
		t.Error("groups[kids]: kids should be blocked")
	}
	// Bypassing the global blocklist does not bypass a per-client filter policy.
	if resp := askScope(srv, "blocked.test.", ungrouped, "", "dns"); resp.Rcode != dns.RcodeNameError {
		t.Errorf("groups[kids]: policy-blocked name for ungrouped rcode=%d, want NXDOMAIN", resp.Rcode)
	}
	up.calls = 0
	if resp := askScope(srv, "ads.example.net.", guest, "", "dns"); !forwarded(resp) || up.calls != 1 {
		t.Errorf("groups[kids]: guest rcode=%d upstream calls=%d, want forwarded", resp.Rcode, up.calls)
	}
	up.calls = 0
	if resp := askScope(srv, "ads.example.net.", ungrouped, "", "dns"); !forwarded(resp) || up.calls != 1 {
		t.Errorf("groups[kids]: ungrouped rcode=%d upstream calls=%d, want forwarded", resp.Rcode, up.calls)
	}

	if err := srv.SetBlocklistScope(control.BlocklistScope{Mode: control.BlocklistScopeGroups, Groups: []string{}}); err != nil {
		t.Fatal(err)
	}
	up.calls = 0
	if resp := askScope(srv, "ads.example.net.", kids, "", "dns"); !forwarded(resp) || up.calls != 1 {
		t.Errorf("groups[]: kids rcode=%d upstream calls=%d, want forwarded", resp.Rcode, up.calls)
	}
}

func TestBlocklistScopeDoHClientTieBreak(t *testing.T) {
	srv, up := newScopeTestServer(t)
	mustGroups(t, srv.rec, []control.ClientGroup{
		{ID: "a-generic", Networks: []string{"192.168.1.0/24"}},
		{ID: "b-kids", Networks: []string{"192.168.1.0/24"}, Clients: []string{"kids"}},
		{ID: "alldoh", Networks: []string{"*"}, Clients: []string{"*"}},
	})
	ip := net.IPv4(192, 168, 1, 5)
	if err := srv.SetBlocklistScope(control.BlocklistScope{Mode: control.BlocklistScopeGroups, Groups: []string{"b-kids"}}); err != nil {
		t.Fatal(err)
	}
	if resp := askScope(srv, "ads.example.net.", ip, "kids", control.ProtoDoH); resp.Rcode != dns.RcodeNameError {
		t.Errorf("DoH with kids id rcode=%d, want NXDOMAIN", resp.Rcode)
	}
	up.calls = 0
	if resp := askScope(srv, "ads.example.net.", ip, "", control.ProtoDoH); resp.Rcode != dns.RcodeSuccess || up.calls != 1 {
		t.Errorf("DoH without id rcode=%d upstream calls=%d, want forwarded", resp.Rcode, up.calls)
	}

	if err := srv.SetBlocklistScope(control.BlocklistScope{Mode: control.BlocklistScopeGroups, Groups: []string{"alldoh"}}); err != nil {
		t.Fatal(err)
	}
	up.calls = 0
	if resp := askScope(srv, "ads.example.net.", net.IPv4(10, 0, 0, 5), "", control.ProtoDNS); resp.Rcode != dns.RcodeSuccess || up.calls != 1 {
		t.Errorf("all-DoH group plain DNS rcode=%d upstream calls=%d, want forwarded", resp.Rcode, up.calls)
	}
	if resp := askScope(srv, "ads.example.net.", net.IPv4(10, 0, 0, 5), "", control.ProtoDoH); resp.Rcode != dns.RcodeNameError {
		t.Errorf("all-DoH group DoH rcode=%d, want NXDOMAIN", resp.Rcode)
	}
}

func TestBlocklistScopeLocalRecordBypass(t *testing.T) {
	srv, _ := newScopeTestServer(t)
	if err := srv.rec.SetRecords([]control.RecordEntry{{Domain: "alias.lan", Type: "CNAME", Value: "ads.example.net."}}); err != nil {
		t.Fatal(err)
	}
	mustGroups(t, srv.rec, []control.ClientGroup{{ID: "kids", Networks: []string{"192.168.1.0/24"}}})
	if err := srv.SetBlocklistScope(control.BlocklistScope{Mode: control.BlocklistScopeGroups, Groups: []string{"kids"}}); err != nil {
		t.Fatal(err)
	}
	if resp := askScopeType(srv, "alias.lan.", net.IPv4(192, 168, 1, 5), "", control.ProtoDNS, dns.TypeCNAME); resp.Rcode != dns.RcodeNameError {
		t.Errorf("member local CNAME to blocked target rcode=%d, want NXDOMAIN", resp.Rcode)
	}
	resp := askScopeType(srv, "alias.lan.", net.IPv4(10, 0, 0, 5), "", control.ProtoDNS, dns.TypeCNAME)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("bypassing local CNAME rcode=%d answers=%d, want NOERROR with 1 answer", resp.Rcode, len(resp.Answer))
	}
	c, ok := resp.Answer[0].(*dns.CNAME)
	if !ok || c.Target != "ads.example.net." {
		t.Errorf("bypassing answer = %v, want CNAME ads.example.net.", resp.Answer[0])
	}
}

func TestBlocklistScopeAPIAndStats(t *testing.T) {
	srv, _ := newScopeTestServer(t)
	ctrl := control.NewServerWithBlocklist("tok", srv.cfg.Store, srv.cache, &control.Counters{}, "test", srv.cfg.Blocklist)
	ctrl.SetBlocklistScopeController(srv)
	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()

	do := func(method, body string) (*http.Response, []byte) {
		t.Helper()
		req, _ := http.NewRequest(method, ts.URL+"/api/v1/blocklist/scope", bytes.NewReader([]byte(body)))
		req.Header.Set("Authorization", "Bearer tok")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp, buf.Bytes()
	}

	want := control.BlocklistScope{Mode: "groups", Groups: []string{"kids"}}
	body, _ := json.Marshal(control.SetBlocklistScopeRequest{Scope: want})
	resp, raw := do(http.MethodPut, string(body))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT status=%d body=%s", resp.StatusCode, raw)
	}
	resp, raw = do(http.MethodGet, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET status=%d", resp.StatusCode)
	}
	var got control.BlocklistScope
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Mode != want.Mode || len(got.Groups) != 1 || got.Groups[0] != "kids" {
		t.Errorf("GET scope = %+v, want %+v", got, want)
	}

	sreq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/stats", nil)
	sreq.Header.Set("Authorization", "Bearer tok")
	sresp, err := http.DefaultClient.Do(sreq)
	if err != nil {
		t.Fatal(err)
	}
	defer sresp.Body.Close()
	var st control.StatsResponse
	if err := json.NewDecoder(sresp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	if st.BlocklistScopeHash != control.BlocklistScopeHash(want) {
		t.Errorf("stats blocklist_scope_hash = %d, want %d", st.BlocklistScopeHash, control.BlocklistScopeHash(want))
	}

	resp, _ = do(http.MethodPut, `{"scope":{"mode":"bogus"}}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("invalid scope status = %d, want 400", resp.StatusCode)
	}
}

// A more-specific unselected group wins over a broader selected group, so its
// client bypasses even though the broad group is in scope.
func TestBlocklistScopeMostSpecificGroupWins(t *testing.T) {
	srv, up := newScopeTestServer(t)
	mustGroups(t, srv.rec, []control.ClientGroup{
		{ID: "broad", Networks: []string{"10.0.0.0/8"}},
		{ID: "specific", Networks: []string{"10.1.0.0/16"}},
	})
	broadClient := net.IPv4(10, 2, 2, 3)
	specificClient := net.IPv4(10, 1, 2, 3)
	if err := srv.SetBlocklistScope(control.BlocklistScope{Mode: control.BlocklistScopeGroups, Groups: []string{"broad"}}); err != nil {
		t.Fatal(err)
	}
	if resp := askScope(srv, "ads.example.net.", broadClient, "", control.ProtoDNS); resp.Rcode != dns.RcodeNameError {
		t.Errorf("broad client rcode=%d, want NXDOMAIN", resp.Rcode)
	}
	up.calls = 0
	if resp := askScope(srv, "ads.example.net.", specificClient, "", control.ProtoDNS); resp.Rcode != dns.RcodeSuccess || up.calls != 1 {
		t.Errorf("more-specific unselected client rcode=%d upstream calls=%d, want forwarded", resp.Rcode, up.calls)
	}
	if err := srv.SetBlocklistScope(control.BlocklistScope{Mode: control.BlocklistScopeGroups, Groups: []string{"specific"}}); err != nil {
		t.Fatal(err)
	}
	if resp := askScope(srv, "ads.example.net.", specificClient, "", control.ProtoDNS); resp.Rcode != dns.RcodeNameError {
		t.Errorf("specific client rcode=%d, want NXDOMAIN", resp.Rcode)
	}
	up.calls = 0
	if resp := askScope(srv, "ads.example.net.", broadClient, "", control.ProtoDNS); resp.Rcode != dns.RcodeSuccess || up.calls != 1 {
		t.Errorf("broad unselected client rcode=%d upstream calls=%d, want forwarded", resp.Rcode, up.calls)
	}
}

// Deleting a selected group must not error; its former members now match no
// group and bypass the blocklist.
func TestBlocklistScopeDeletedGroupBypasses(t *testing.T) {
	srv, up := newScopeTestServer(t)
	mustGroups(t, srv.rec, []control.ClientGroup{{ID: "kids", Networks: []string{"192.168.1.0/24"}}})
	if err := srv.SetBlocklistScope(control.BlocklistScope{Mode: control.BlocklistScopeGroups, Groups: []string{"kids"}}); err != nil {
		t.Fatal(err)
	}
	ip := net.IPv4(192, 168, 1, 5)
	if resp := askScope(srv, "ads.example.net.", ip, "", control.ProtoDNS); resp.Rcode != dns.RcodeNameError {
		t.Fatalf("before delete rcode=%d, want NXDOMAIN", resp.Rcode)
	}
	mustGroups(t, srv.rec, []control.ClientGroup{{ID: "guest", Networks: []string{"192.168.2.0/24"}}})
	up.calls = 0
	if resp := askScope(srv, "ads.example.net.", ip, "", control.ProtoDNS); resp.Rcode != dns.RcodeSuccess || up.calls != 1 {
		t.Errorf("after group delete rcode=%d upstream calls=%d, want forwarded", resp.Rcode, up.calls)
	}
}

type gateUp struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
	calls   atomic.Int64
}

func (g *gateUp) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	g.calls.Add(1)
	g.once.Do(func() { close(g.started) })
	select {
	case <-g.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	m := new(dns.Msg)
	m.SetReply(q)
	name := q.Question[0].Name
	m.Answer = []dns.RR{
		&dns.CNAME{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "ads.example.net."},
		&dns.A{Hdr: dns.RR_Header{Name: "ads.example.net.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 9)},
	}
	return m, nil
}

// A shared singleflight fetch must not leak the leader's blocklist scope to a
// coalesced waiter: the leader is in the blocking group, the waiter bypasses.
func TestBlocklistScopeSingleflightDoesNotLeakLeader(t *testing.T) {
	srv, _ := newScopeTestServer(t)
	mustGroups(t, srv.rec, []control.ClientGroup{{ID: "kids", Networks: []string{"192.168.1.0/24"}}})
	if err := srv.SetBlocklistScope(control.BlocklistScope{Mode: control.BlocklistScopeGroups, Groups: []string{"kids"}}); err != nil {
		t.Fatal(err)
	}
	up := &gateUp{started: make(chan struct{}), release: make(chan struct{})}
	srv.pool = upstream.NewPoolWithAuto(up)
	kids := net.IPv4(192, 168, 1, 5)
	other := net.IPv4(10, 0, 0, 5)

	kidsCh := make(chan *dns.Msg, 1)
	otherCh := make(chan *dns.Msg, 1)
	go func() { kidsCh <- askScope(srv, "alias.lan.", kids, "", control.ProtoDNS) }()
	select {
	case <-up.started:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream fetch did not start")
	}
	go func() { otherCh <- askScope(srv, "alias.lan.", other, "", control.ProtoDNS) }()
	time.Sleep(50 * time.Millisecond)
	close(up.release)

	kidsResp := <-kidsCh
	otherResp := <-otherCh
	if kidsResp.Rcode != dns.RcodeNameError {
		t.Errorf("selected client rcode=%d, want NXDOMAIN", kidsResp.Rcode)
	}
	if otherResp.Rcode != dns.RcodeSuccess || len(otherResp.Answer) == 0 {
		t.Errorf("bypassing waiter rcode=%d answers=%d, want allowed answer (leader scope leaked?)", otherResp.Rcode, len(otherResp.Answer))
	}
	if got := up.calls.Load(); got != 1 {
		t.Errorf("upstream fetches = %d, want 1 (coalesced waiter must share the fetch)", got)
	}
	// A cached answer must not let a later selected query block the bypassing client.
	if resp := askScope(srv, "alias.lan.", kids, "", control.ProtoDNS); resp.Rcode != dns.RcodeNameError {
		t.Errorf("later selected client rcode=%d, want NXDOMAIN", resp.Rcode)
	}
	if resp := askScope(srv, "alias.lan.", other, "", control.ProtoDNS); resp.Rcode != dns.RcodeSuccess || len(resp.Answer) == 0 {
		t.Errorf("later bypassing client rcode=%d answers=%d, want allowed answer", resp.Rcode, len(resp.Answer))
	}
}

// Mirrored singleflight direction: the bypassing client leads and the selected
// client coalesces onto its fetch; only the selected client is blocked.
func TestBlocklistScopeSingleflightBypassLeaderBlocksWaiter(t *testing.T) {
	srv, _ := newScopeTestServer(t)
	mustGroups(t, srv.rec, []control.ClientGroup{{ID: "kids", Networks: []string{"192.168.1.0/24"}}})
	if err := srv.SetBlocklistScope(control.BlocklistScope{Mode: control.BlocklistScopeGroups, Groups: []string{"kids"}}); err != nil {
		t.Fatal(err)
	}
	up := &gateUp{started: make(chan struct{}), release: make(chan struct{})}
	srv.pool = upstream.NewPoolWithAuto(up)
	kids := net.IPv4(192, 168, 1, 5)
	other := net.IPv4(10, 0, 0, 5)

	otherCh := make(chan *dns.Msg, 1)
	kidsCh := make(chan *dns.Msg, 1)
	go func() { otherCh <- askScope(srv, "alias.lan.", other, "", control.ProtoDNS) }()
	select {
	case <-up.started:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream fetch did not start")
	}
	go func() { kidsCh <- askScope(srv, "alias.lan.", kids, "", control.ProtoDNS) }()
	time.Sleep(50 * time.Millisecond)
	close(up.release)

	otherResp := <-otherCh
	kidsResp := <-kidsCh
	if otherResp.Rcode != dns.RcodeSuccess || len(otherResp.Answer) == 0 {
		t.Errorf("bypassing leader rcode=%d answers=%d, want allowed answer", otherResp.Rcode, len(otherResp.Answer))
	}
	if kidsResp.Rcode != dns.RcodeNameError {
		t.Errorf("selected waiter rcode=%d, want NXDOMAIN", kidsResp.Rcode)
	}
	if got := up.calls.Load(); got != 1 {
		t.Errorf("upstream fetches = %d, want 1 (coalesced waiter must share the fetch)", got)
	}
}
