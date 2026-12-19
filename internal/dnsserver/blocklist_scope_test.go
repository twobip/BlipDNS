package dnsserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/miekg/dns"
	"github.com/twobip/BlipDNS/internal/blocklist"
	"github.com/twobip/BlipDNS/internal/control"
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
