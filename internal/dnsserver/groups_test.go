package dnsserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
	"github.com/twobip/BlipDNS/internal/blocklist"
	"github.com/twobip/BlipDNS/internal/control"
)

func mustGroups(t *testing.T, rs *RecordStore, groups []control.ClientGroup) {
	t.Helper()
	if err := rs.SetClientGroups(groups); err != nil {
		t.Fatalf("SetClientGroups: %v", err)
	}
}

// A group record shadows the fleet-wide record for members only; everyone
// else keeps the global answer and still resolves names the group omits.
func TestGroupRecordsShadowGlobalPerClient(t *testing.T) {
	rs := NewRecordStore()
	if err := rs.SetRecords([]control.RecordEntry{
		{Domain: "nas.lan", Type: "A", Value: "203.0.113.10"},
		{Domain: "www.lan", Type: "A", Value: "203.0.113.20"},
	}); err != nil {
		t.Fatal(err)
	}
	mustGroups(t, rs, []control.ClientGroup{{
		ID:       "lan",
		Networks: []string{"192.168.1.0/24"},
		Records:  []control.RecordEntry{{Domain: "nas.lan", Type: "A", Value: "192.168.1.10"}},
	}})
	member := net.IPv4(192, 168, 1, 5)
	other := net.IPv4(10, 0, 0, 5)

	resp, ok := rs.LookupFor(q(t, "nas.lan.", dns.TypeA), member, "", false)
	if !ok {
		t.Fatal("member: no local answer")
	}
	if got := aIP(t, resp); got != "192.168.1.10" {
		t.Errorf("member nas.lan = %q, want the group value", got)
	}

	resp, ok = rs.LookupFor(q(t, "nas.lan.", dns.TypeA), other, "", false)
	if !ok {
		t.Fatal("non-member: no local answer")
	}
	if got := aIP(t, resp); got != "203.0.113.10" {
		t.Errorf("non-member nas.lan = %q, want the fleet-wide value", got)
	}

	// A name the group does not define falls through to the fleet-wide set.
	resp, ok = rs.LookupFor(q(t, "www.lan.", dns.TypeA), member, "", false)
	if !ok {
		t.Fatal("member www.lan: group should fall through to global")
	}
	if got := aIP(t, resp); got != "203.0.113.20" {
		t.Errorf("member www.lan = %q, want the global value", got)
	}
}

// The most specific network wins, exactly like filter policies.
func TestGroupRecordsLongestPrefixWins(t *testing.T) {
	rs := NewRecordStore()
	mustGroups(t, rs, []control.ClientGroup{
		{ID: "site-a", Networks: []string{"10.0.0.0/8"}, Records: []control.RecordEntry{{Domain: "x.lan", Type: "A", Value: "10.0.0.1"}}},
		{ID: "site-b", Networks: []string{"10.1.0.0/16"}, Records: []control.RecordEntry{{Domain: "x.lan", Type: "A", Value: "10.1.0.1"}}},
	})
	resp, ok := rs.LookupFor(q(t, "x.lan.", dns.TypeA), net.IPv4(10, 1, 2, 3), "", false)
	if !ok {
		t.Fatal("no answer")
	}
	if got := aIP(t, resp); got != "10.1.0.1" {
		t.Errorf("10.1.2.3 = %q, want the /16 group value", got)
	}
	resp, ok = rs.LookupFor(q(t, "x.lan.", dns.TypeA), net.IPv4(10, 2, 2, 3), "", false)
	if !ok {
		t.Fatal("no answer")
	}
	if got := aIP(t, resp); got != "10.0.0.1" {
		t.Errorf("10.2.2.3 = %q, want the /8 group value", got)
	}
}

// A DoH client ID only breaks ties between equally specific networks; it never
// outranks a longer prefix (the same rule filter.Store uses).
func TestGroupRecordsClientIDTieBreak(t *testing.T) {
	rs := NewRecordStore()
	mustGroups(t, rs, []control.ClientGroup{
		{ID: "a-generic", Networks: []string{"192.168.1.0/24"}, Records: []control.RecordEntry{{Domain: "x.lan", Type: "A", Value: "192.168.1.1"}}},
		{ID: "b-kids", Networks: []string{"192.168.1.0/24"}, Clients: []string{"kids"}, Records: []control.RecordEntry{{Domain: "x.lan", Type: "A", Value: "192.168.1.2"}}},
	})
	member := net.IPv4(192, 168, 1, 5)
	resp, ok := rs.LookupFor(q(t, "x.lan.", dns.TypeA), member, "KIDS", false)
	if !ok {
		t.Fatal("no answer")
	}
	if got := aIP(t, resp); got != "192.168.1.2" {
		t.Errorf("claimed id = %q, want the ID-tied group value (case-insensitive)", got)
	}
	// No ID: deterministic lowest group ID.
	mustGroups(t, rs, []control.ClientGroup{
		{ID: "b-kids", Networks: []string{"192.168.1.0/24"}, Clients: []string{"kids"}, Records: []control.RecordEntry{{Domain: "x.lan", Type: "A", Value: "192.168.1.2"}}},
		{ID: "a-generic", Networks: []string{"192.168.1.0/24"}, Records: []control.RecordEntry{{Domain: "x.lan", Type: "A", Value: "192.168.1.1"}}},
	})
	resp, ok = rs.LookupFor(q(t, "x.lan.", dns.TypeA), member, "", false)
	if !ok {
		t.Fatal("no answer")
	}
	if got := aIP(t, resp); got != "192.168.1.1" {
		t.Errorf("no id = %q, want the lowest-ID group value", got)
	}

	// An ID whose group has a shorter prefix loses to the longer prefix.
	mustGroups(t, rs, []control.ClientGroup{
		{ID: "wide", Networks: []string{"192.168.0.0/16"}, Clients: []string{"kids"}, Records: []control.RecordEntry{{Domain: "x.lan", Type: "A", Value: "192.168.0.1"}}},
		{ID: "narrow", Networks: []string{"192.168.1.0/24"}, Records: []control.RecordEntry{{Domain: "x.lan", Type: "A", Value: "192.168.1.1"}}},
	})
	resp, ok = rs.LookupFor(q(t, "x.lan.", dns.TypeA), member, "kids", false)
	if !ok {
		t.Fatal("no answer")
	}
	if got := aIP(t, resp); got != "192.168.1.1" {
		t.Errorf("id vs longer prefix = %q, want the /24 value", got)
	}
}

// An exact group record proves the name exists, so a type it does not carry is
// NODATA for members instead of leaking the global answer of that type.
func TestGroupRecordsExactNameIsNODATA(t *testing.T) {
	rs := NewRecordStore()
	if err := rs.SetRecords([]control.RecordEntry{{Domain: "nas.lan", Type: "AAAA", Value: "2001:db8::1"}}); err != nil {
		t.Fatal(err)
	}
	mustGroups(t, rs, []control.ClientGroup{{
		ID:       "lan",
		Networks: []string{"192.168.1.0/24"},
		Records:  []control.RecordEntry{{Domain: "nas.lan", Type: "A", Value: "192.168.1.10"}},
	}})
	resp, ok := rs.LookupFor(q(t, "nas.lan.", dns.TypeAAAA), net.IPv4(192, 168, 1, 5), "", false)
	if !ok {
		t.Fatal("member AAAA: want authoritative NODATA, got fallthrough")
	}
	if len(resp.Answer) != 0 {
		t.Errorf("member AAAA answers = %d, want 0 (NODATA)", len(resp.Answer))
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Errorf("member AAAA rcode = %v, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
}

// PTR synthesis is layered too: a group's record is only visible to its
// members, and a non-member still gets the fleet-wide name.
func TestGroupRecordsPTRScoped(t *testing.T) {
	rs := NewRecordStore()
	if err := rs.SetRecords([]control.RecordEntry{{Domain: "nas.lan", Type: "A", Value: "203.0.113.10"}}); err != nil {
		t.Fatal(err)
	}
	mustGroups(t, rs, []control.ClientGroup{{
		ID:       "lan",
		Networks: []string{"192.168.1.0/24"},
		Records:  []control.RecordEntry{{Domain: "nas.internal.lan", Type: "A", Value: "192.168.1.10"}},
	}})
	ptrTarget := func(t *testing.T, resp *dns.Msg) string {
		t.Helper()
		if len(resp.Answer) != 1 {
			t.Fatalf("answers = %d, want 1", len(resp.Answer))
		}
		ptr, ok := resp.Answer[0].(*dns.PTR)
		if !ok {
			t.Fatalf("answer type = %T, want *dns.PTR", resp.Answer[0])
		}
		return ptr.Ptr
	}
	resp, ok := rs.LookupFor(q(t, "10.1.168.192.in-addr.arpa.", dns.TypePTR), net.IPv4(192, 168, 1, 5), "", false)
	if !ok {
		t.Fatal("member PTR: no answer")
	}
	if got := ptrTarget(t, resp); got != "nas.internal.lan." {
		t.Errorf("member PTR = %q, want nas.internal.lan.", got)
	}
	// A non-member cannot see the group's private name.
	if _, ok := rs.LookupFor(q(t, "10.1.168.192.in-addr.arpa.", dns.TypePTR), net.IPv4(10, 0, 0, 5), "", false); ok {
		t.Error("non-member PTR leaked a group record")
	}
}

// A wildcard group record answers subdomains for members only.
func TestGroupRecordsWildcard(t *testing.T) {
	rs := NewRecordStore()
	mustGroups(t, rs, []control.ClientGroup{{
		ID:       "lan",
		Networks: []string{"192.168.1.0/24"},
		Records:  []control.RecordEntry{{Domain: "*.corp.lan", Type: "A", Value: "192.168.1.50"}},
	}})
	member := net.IPv4(192, 168, 1, 5)
	resp, ok := rs.LookupFor(q(t, "host.corp.lan.", dns.TypeA), member, "", false)
	if !ok {
		t.Fatal("member wildcard: no answer")
	}
	if got := aIP(t, resp); got != "192.168.1.50" {
		t.Errorf("wildcard = %q, want 192.168.1.50", got)
	}
	if _, ok := rs.LookupFor(q(t, "host.corp.lan.", dns.TypeA), net.IPv4(10, 0, 0, 5), "", false); ok {
		t.Error("non-member saw a group wildcard")
	}
}

// Group records and the fleet-wide set survive a restart together, and the
// hashes the controller reconciles against are identical after reload.
func TestGroupRecordsCacheSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.cache")
	recs := []control.RecordEntry{{Domain: "global.lan", Type: "A", Value: "203.0.113.5"}}
	groups := []control.ClientGroup{{
		ID:       "lan",
		Name:     "LAN",
		Networks: []string{"192.168.1.0/24"},
		Records:  []control.RecordEntry{{Domain: "nas.lan", Type: "A", Value: "192.168.1.10"}},
	}}
	first := NewRecordStore()
	if _, err := first.SetCachePath(path); err != nil {
		t.Fatal(err)
	}
	if err := first.SetRecords(recs); err != nil {
		t.Fatal(err)
	}
	mustGroups(t, first, groups)

	second := NewRecordStore()
	if _, err := second.SetCachePath(path); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if second.Hash() != first.Hash() {
		t.Errorf("records hash after reload = %d, want %d", second.Hash(), first.Hash())
	}
	if second.GroupsHash() != first.GroupsHash() {
		t.Errorf("groups hash after reload = %d, want %d", second.GroupsHash(), first.GroupsHash())
	}
	resp, ok := second.LookupFor(q(t, "nas.lan.", dns.TypeA), net.IPv4(192, 168, 1, 5), "", false)
	if !ok {
		t.Fatal("reloaded group record not served")
	}
	if got := aIP(t, resp); got != "192.168.1.10" {
		t.Errorf("reloaded group A = %q", got)
	}
	if _, ok := second.LookupFor(q(t, "nas.lan.", dns.TypeA), net.IPv4(10, 0, 0, 5), "", false); ok {
		t.Error("reloaded group leaked to a non-member")
	}
}

// A version-1 cache (bare record array) still loads after an upgrade; groups
// start empty and the controller re-pushes them.
func TestLegacyRecordsCacheStillLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.cache")
	if err := os.WriteFile(path, []byte(`[{"domain":"old.lan","type":"A","value":"203.0.113.9"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	rs := NewRecordStore()
	n, err := rs.SetCachePath(path)
	if err != nil || n != 1 {
		t.Fatalf("legacy load = %d, %v; want 1, nil", n, err)
	}
	if _, ok := rs.Lookup(q(t, "old.lan.", dns.TypeA)); !ok {
		t.Error("legacy record not served after upgrade")
	}
	if rs.GroupsHash() != 0 {
		t.Errorf("legacy cache groups hash = %d, want 0", rs.GroupsHash())
	}
}

// Bad groups are rejected wholesale, leaving the previous groups in place.
func TestSetClientGroupsRejectsInvalid(t *testing.T) {
	rs := NewRecordStore()
	mustGroups(t, rs, []control.ClientGroup{{
		ID:       "lan",
		Networks: []string{"192.168.1.0/24"},
		Records:  []control.RecordEntry{{Domain: "nas.lan", Type: "A", Value: "192.168.1.10"}},
	}})
	before := rs.GroupsHash()
	cases := [][]control.ClientGroup{
		{{ID: "bad", Networks: []string{"not-a-cidr"}}},
		{{ID: "", Networks: []string{"192.168.1.0/24"}}},
		{{ID: "empty", Networks: nil}},
		{{ID: "dup", Networks: []string{"192.168.1.0/24"}}, {ID: "dup", Networks: []string{"10.0.0.0/8"}}},
		{{ID: "rec", Networks: []string{"192.168.1.0/24"}, Records: []control.RecordEntry{{Domain: "x.lan", Type: "MX", Value: "mail.lan"}}}},
		// "*" networks cannot be scoped by a specific (self-asserted) ID.
		{{ID: "star-id", Networks: []string{"*"}, Clients: []string{"kids"}}},
		// "/0" is the same guard as "*": every address plus a claimable ID.
		{{ID: "flat-id", Networks: []string{"0.0.0.0/0"}, Clients: []string{"kids"}}},
		{{ID: "bang-star", Networks: []string{"*"}, Clients: []string{"!*"}}},
		{{ID: "only-exclude-net", Networks: []string{"!10.0.0.0/8"}}},
		// An ID that can never arrive as a /dns-query segment is rejected
		// instead of silently widening the group to its whole network.
		{{ID: "bad-id", Networks: []string{"192.168.1.0/24"}, Clients: []string{"kids tablet"}}},
	}
	for i, groups := range cases {
		if err := rs.SetClientGroups(groups); err == nil {
			t.Errorf("case %d: expected validation error, got nil", i)
		}
	}
	if rs.GroupsHash() != before {
		t.Error("a rejected push changed the live groups")
	}
}

// The query path consults the group view before upstream: a member gets the
// group answer, a non-member gets the global answer, and a name only the group
// defines sends the non-member upstream.
func TestServeUsesGroupRecordsPerClient(t *testing.T) {
	srv, up := newTestServer(t)
	srv.rec = NewRecordStore()
	if err := srv.rec.SetRecords([]control.RecordEntry{
		{Domain: "nas.lan.", Type: "A", Value: "203.0.113.10"},
	}); err != nil {
		t.Fatal(err)
	}
	mustGroups(t, srv.rec, []control.ClientGroup{{
		ID:       "lan",
		Networks: []string{"192.168.1.0/24"},
		Records: []control.RecordEntry{
			{Domain: "nas.lan.", Type: "A", Value: "192.168.1.10"},
			{Domain: "printer.lan.", Type: "A", Value: "192.168.1.20"},
		},
	}})
	ask := func(name string, ip net.IP) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeA)
		return srv.serve(context.Background(), ip, "", "dns", m)
	}

	resp := ask("nas.lan.", net.IPv4(192, 168, 1, 5))
	if len(resp.Answer) != 1 {
		t.Fatalf("member answers = %d, want 1", len(resp.Answer))
	}
	if got := resp.Answer[0].(*dns.A).A.String(); got != "192.168.1.10" {
		t.Errorf("member nas.lan = %q, want the group value", got)
	}
	if up.calls != 0 {
		t.Errorf("member query hit upstream %d times, want 0", up.calls)
	}

	up.calls = 0
	resp = ask("nas.lan.", net.IPv4(10, 0, 0, 5))
	if got := resp.Answer[0].(*dns.A).A.String(); got != "203.0.113.10" {
		t.Errorf("non-member nas.lan = %q, want the global value", got)
	}

	// A name only the group defines: members answer locally, everyone else
	// forwards.
	resp = ask("printer.lan.", net.IPv4(192, 168, 1, 5))
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "192.168.1.20" {
		t.Errorf("member printer.lan = %+v, want 192.168.1.20", resp.Answer)
	}
	up.calls = 0
	ask("printer.lan.", net.IPv4(10, 0, 0, 5))
	if up.calls != 1 {
		t.Errorf("non-member printer.lan upstream calls = %d, want 1", up.calls)
	}
}

// The management API push reaches the same store the query path reads, and
// stats reports the group hash the controller reconciles against.
func TestManagementAPIPushesGroupsToQueryPath(t *testing.T) {
	srv, _ := newTestServer(t)
	srv.rec = NewRecordStore()
	ctrl := control.NewServerWithBlocklist("tok", srv.cfg.Store, srv.cache, &control.Counters{}, "test", blocklist.New())
	ctrl.SetClientGroupController(srv)
	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()

	groups := []control.ClientGroup{{
		ID:       "lan",
		Networks: []string{"192.168.1.0/24"},
		Records:  []control.RecordEntry{{Domain: "nas.lan.", Type: "A", Value: "192.168.1.10"}},
	}}
	body, _ := json.Marshal(control.SetClientGroupsRequest{Groups: groups})
	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/clientgroups", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT status = %d, want 200", resp.StatusCode)
	}

	// The query path now serves the pushed group record to a member.
	m := new(dns.Msg)
	m.SetQuestion("nas.lan.", dns.TypeA)
	out := srv.serve(context.Background(), net.IPv4(192, 168, 1, 5), "", "dns", m)
	if len(out.Answer) != 1 || out.Answer[0].(*dns.A).A.String() != "192.168.1.10" {
		t.Fatalf("member answer = %+v, want 192.168.1.10", out.Answer)
	}

	// Stats exposes groups_hash for reconciliation.
	sreq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/stats", nil)
	sreq.Header.Set("Authorization", "Bearer tok")
	sresp, err := http.DefaultClient.Do(sreq)
	if err != nil {
		t.Fatal(err)
	}
	var st control.StatsResponse
	if err := json.NewDecoder(sresp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	sresp.Body.Close()
	if st.GroupsHash != control.ClientGroupsHash(groups) {
		t.Errorf("stats groups_hash = %d, want %d", st.GroupsHash, control.ClientGroupsHash(groups))
	}

	// GET reads the same set back (the controller's readback path).
	gre, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/clientgroups", nil)
	gre.Header.Set("Authorization", "Bearer tok")
	gresp, err := http.DefaultClient.Do(gre)
	if err != nil {
		t.Fatal(err)
	}
	var got control.ClientGroupsResponse
	if err := json.NewDecoder(gresp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	gresp.Body.Close()
	if len(got.Groups) != 1 || got.Groups[0].ID != "lan" || len(got.Groups[0].Records) != 1 {
		t.Errorf("readback groups = %+v", got.Groups)
	}
}

// The two pushes are independent: a later fleet-wide records push must not
// drop the client groups (or vice versa).
func TestRecordPushesAreIndependent(t *testing.T) {
	rs := NewRecordStore()
	if err := rs.SetRecords([]control.RecordEntry{{Domain: "global.lan", Type: "A", Value: "203.0.113.1"}}); err != nil {
		t.Fatal(err)
	}
	mustGroups(t, rs, []control.ClientGroup{{
		ID:       "lan",
		Networks: []string{"192.168.1.0/24"},
		Records:  []control.RecordEntry{{Domain: "nas.lan", Type: "A", Value: "192.168.1.10"}},
	}})
	// A later records push (the controller's record reconciler) keeps groups.
	if err := rs.SetRecords([]control.RecordEntry{{Domain: "global.lan", Type: "A", Value: "203.0.113.2"}}); err != nil {
		t.Fatal(err)
	}
	resp, ok := rs.LookupFor(q(t, "nas.lan.", dns.TypeA), net.IPv4(192, 168, 1, 5), "", false)
	if !ok {
		t.Fatal("records push dropped the client groups")
	}
	if got := aIP(t, resp); got != "192.168.1.10" {
		t.Errorf("group answer after records push = %q", got)
	}
	// And a groups push keeps the fleet-wide records.
	mustGroups(t, rs, []control.ClientGroup{{
		ID:       "guest",
		Networks: []string{"10.0.0.0/8"},
		Records:  []control.RecordEntry{{Domain: "nas.lan", Type: "A", Value: "10.0.0.10"}},
	}})
	resp, ok = rs.LookupFor(q(t, "global.lan.", dns.TypeA), net.IPv4(192, 168, 1, 5), "", false)
	if !ok {
		t.Fatal("groups push dropped the fleet-wide records")
	}
	if got := aIP(t, resp); got != "203.0.113.2" {
		t.Errorf("global answer after groups push = %q", got)
	}
}

// "*" in Networks matches every source address, so one group can cover all
// clients (plain and DoH).
func TestGroupStarNetworksMatchesAllClients(t *testing.T) {
	rs := NewRecordStore()
	mustGroups(t, rs, []control.ClientGroup{{
		ID:       "everyone",
		Networks: []string{"*"},
		Records:  []control.RecordEntry{{Domain: "nas.lan", Type: "A", Value: "192.168.1.10"}},
	}})
	for _, ip := range []net.IP{net.IPv4(192, 168, 1, 5), net.IPv4(203, 0, 113, 9), net.ParseIP("2001:db8::5")} {
		for _, doh := range []bool{false, true} {
			resp, ok := rs.LookupFor(q(t, "nas.lan.", dns.TypeA), ip, "", doh)
			if !ok {
				t.Fatalf("%v doh=%v: no answer", ip, doh)
			}
			if got := aIP(t, resp); got != "192.168.1.10" {
				t.Errorf("%v doh=%v = %q, want 192.168.1.10", ip, doh, got)
			}
		}
	}
}

// "*" in Clients selects every DoH client (with or without an ID) and never a
// plain-DNS client, so networks:"*" + clients:"*" is "all DoH clients".
func TestGroupStarClientsMatchesAllDoH(t *testing.T) {
	rs := NewRecordStore()
	if err := rs.SetRecords([]control.RecordEntry{{Domain: "nas.lan", Type: "A", Value: "203.0.113.10"}}); err != nil {
		t.Fatal(err)
	}
	mustGroups(t, rs, []control.ClientGroup{{
		ID:       "doh",
		Networks: []string{"*"},
		Clients:  []string{"*"},
		Records:  []control.RecordEntry{{Domain: "nas.lan", Type: "A", Value: "198.51.100.10"}},
	}})
	member := net.IPv4(192, 168, 1, 5)
	for _, id := range []string{"", "any-device"} {
		resp, ok := rs.LookupFor(q(t, "nas.lan.", dns.TypeA), member, id, true)
		if !ok {
			t.Fatalf("DoH id=%q: no answer", id)
		}
		if got := aIP(t, resp); got != "198.51.100.10" {
			t.Errorf("DoH id=%q = %q, want the all-DoH group value", id, got)
		}
	}
	// Plain DNS from the same address stays on the fleet-wide record.
	resp, ok := rs.LookupFor(q(t, "nas.lan.", dns.TypeA), member, "", false)
	if !ok {
		t.Fatal("plain: no answer")
	}
	if got := aIP(t, resp); got != "203.0.113.10" {
		t.Errorf("plain = %q, want the fleet-wide value", got)
	}
}

// "*" clients are scoped by networks like any other group: a DoH client
// outside the CIDR does not match.
func TestGroupStarClientsRequiresNetwork(t *testing.T) {
	rs := NewRecordStore()
	mustGroups(t, rs, []control.ClientGroup{{
		ID:       "lan-doh",
		Networks: []string{"192.168.1.0/24"},
		Clients:  []string{"*"},
		Records:  []control.RecordEntry{{Domain: "nas.lan", Type: "A", Value: "192.168.1.10"}},
	}})
	if _, ok := rs.LookupFor(q(t, "nas.lan.", dns.TypeA), net.IPv4(192, 168, 1, 5), "", true); !ok {
		t.Error("DoH inside the network did not match")
	}
	if _, ok := rs.LookupFor(q(t, "nas.lan.", dns.TypeA), net.IPv4(10, 0, 0, 5), "", true); ok {
		t.Error("DoH outside the network matched")
	}
}

// Precedence at equal specificity: a specific DoH client ID beats "*"
// (all DoH), which beats a plain network-only match. That is what makes an
// all-plain group and an all-DoH group coexist when both use networks:"*".
func TestGroupStarClientPrecedence(t *testing.T) {
	rs := NewRecordStore()
	// Equal specificity (/16) so only the client dimension can break the tie.
	// ("*" networks + a specific ID is rejected, so use a real CIDR here.)
	mustGroups(t, rs, []control.ClientGroup{
		{ID: "a-plain", Networks: []string{"192.168.0.0/16"}, Records: []control.RecordEntry{{Domain: "x.lan", Type: "A", Value: "10.0.0.1"}}},
		{ID: "b-anydoh", Networks: []string{"192.168.0.0/16"}, Clients: []string{"*"}, Records: []control.RecordEntry{{Domain: "x.lan", Type: "A", Value: "10.0.0.2"}}},
		{ID: "c-kids", Networks: []string{"192.168.0.0/16"}, Clients: []string{"kids"}, Records: []control.RecordEntry{{Domain: "x.lan", Type: "A", Value: "10.0.0.3"}}},
	})
	ip := net.IPv4(192, 168, 1, 5)
	cases := []struct {
		id   string
		doh  bool
		want string
	}{
		{"", false, "10.0.0.1"}, // plain: only the network group matches
		{"", true, "10.0.0.2"},  // DoH, no ID: "*" wins over the plain group
		{"kids", true, "10.0.0.3"},
	}
	for _, c := range cases {
		resp, ok := rs.LookupFor(q(t, "x.lan.", dns.TypeA), ip, c.id, c.doh)
		if !ok {
			t.Fatalf("id=%q doh=%v: no answer", c.id, c.doh)
		}
		if got := aIP(t, resp); got != c.want {
			t.Errorf("id=%q doh=%v = %q, want %q", c.id, c.doh, got, c.want)
		}
	}
}

// The query path marks DoH requests, so a clients:"*" group applies there and
// not on classic DNS.
func TestServeStarClientsIsTransportAware(t *testing.T) {
	srv, up := newTestServer(t)
	srv.rec = NewRecordStore()
	mustGroups(t, srv.rec, []control.ClientGroup{{
		ID:       "doh",
		Networks: []string{"*"},
		Clients:  []string{"*"},
		Records:  []control.RecordEntry{{Domain: "nas.lan.", Type: "A", Value: "198.51.100.10"}},
	}})
	ask := func(proto string) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("nas.lan.", dns.TypeA)
		return srv.serve(context.Background(), net.IPv4(192, 168, 1, 5), "", proto, m)
	}
	resp := ask(control.ProtoDoH)
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "198.51.100.10" {
		t.Fatalf("DoH answer = %+v, want the all-DoH group value", resp.Answer)
	}
	// Classic DNS misses the group and falls through to upstream.
	up.calls = 0
	ask("dns")
	if up.calls != 1 {
		t.Errorf("plain query upstream calls = %d, want 1 (group must not match)", up.calls)
	}
}

// A group CNAME pointing at a blocked domain must still be blocked: local
// records bypass the cache, never the filter.
func TestGroupCNAMEToBlockedTargetIsBlocked(t *testing.T) {
	srv, _ := newTestServer(t) // policy p: 10.0.0.0/8 blocks "blocked.test"
	srv.rec = NewRecordStore()
	mustGroups(t, srv.rec, []control.ClientGroup{{
		ID:       "lan",
		Networks: []string{"10.0.0.0/8"},
		Records: []control.RecordEntry{
			{Domain: "alias.lan.", Type: "CNAME", Value: "blocked.test."},
		},
	}})
	m := new(dns.Msg)
	// A local CNAME answers CNAME queries (an A query is NODATA for the local
	// store), so query the type the record carries.
	m.SetQuestion("alias.lan.", dns.TypeCNAME)
	resp := srv.serve(context.Background(), net.IPv4(10, 0, 0, 5), "", "dns", m)
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("group CNAME to a blocked target: rcode=%s, want NXDOMAIN", dns.RcodeToString[resp.Rcode])
	}
}

// v6Arpa builds the reverse-DNS name for an IPv6 address.
func v6Arpa(ip net.IP) string {
	b := ip.To16()
	labels := make([]string, 0, 32)
	for i := len(b) - 1; i >= 0; i-- {
		labels = append(labels, hexNibble(b[i]&0xf), hexNibble(b[i]>>4))
	}
	return strings.Join(labels, ".") + ".ip6.arpa."
}

func hexNibble(n byte) string { return string("0123456789abcdef"[n&0xf]) }

// Group matching and PTR synthesis work for IPv6 CIDRs too.
func TestGroupIPv6NetworkAndPTR(t *testing.T) {
	rs := NewRecordStore()
	mustGroups(t, rs, []control.ClientGroup{{
		ID:       "v6",
		Networks: []string{"2001:db8:1::/64"},
		Records:  []control.RecordEntry{{Domain: "nas6.lan", Type: "AAAA", Value: "2001:db8:1::10"}},
	}})
	member := net.ParseIP("2001:db8:1::5")
	other := net.ParseIP("2001:db8:2::5")
	resp, ok := rs.LookupFor(q(t, "nas6.lan.", dns.TypeAAAA), member, "", false)
	if !ok || len(resp.Answer) != 1 {
		t.Fatalf("v6 member: ok=%v answers=%d", ok, len(resp.Answer))
	}
	if _, ok := rs.LookupFor(q(t, "nas6.lan.", dns.TypeAAAA), other, "", false); ok {
		t.Error("v6 non-member saw the group record")
	}
	// PTR is scoped the same way.
	arpa := v6Arpa(net.ParseIP("2001:db8:1::10"))
	resp, ok = rs.LookupFor(q(t, arpa, dns.TypePTR), member, "", false)
	if !ok {
		t.Fatal("v6 member PTR: no answer")
	}
	ptr, ok := resp.Answer[0].(*dns.PTR)
	if !ok || ptr.Ptr != "nas6.lan." {
		t.Fatalf("v6 PTR = %+v, want nas6.lan.", resp.Answer[0])
	}
	if _, ok := rs.LookupFor(q(t, arpa, dns.TypePTR), other, "", false); ok {
		t.Error("v6 non-member PTR leaked a group record")
	}
}

// A future cache version must fail closed instead of being applied with
// unknown fields dropped.
func TestRecordsCacheUnknownVersionRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.cache")
	if err := os.WriteFile(path, []byte(`{"version":3,"records":[{"domain":"x.lan","type":"A","value":"10.0.0.1"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	rs := NewRecordStore()
	if _, err := rs.SetCachePath(path); err == nil {
		t.Fatal("v3 cache loaded without error")
	}
	if _, ok := rs.Lookup(q(t, "x.lan.", dns.TypeA)); ok {
		t.Error("v3 cache left records behind")
	}
}

// With no groups the cache stays a legacy bare array, so a pre-groups blipd
// can still read it after a rollback.
func TestCacheWithoutGroupsStaysLegacyArray(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.cache")
	rs := NewRecordStore()
	if _, err := rs.SetCachePath(path); err != nil {
		t.Fatal(err)
	}
	if err := rs.SetRecords([]control.RecordEntry{{Domain: "x.lan", Type: "A", Value: "10.0.0.1"}}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 || data[0] != '[' {
		t.Fatalf("cache without groups = %q, want a bare JSON array", data)
	}
}

// Concurrent records/groups pushes must leave the cache consistent with the
// live store (the last write snapshots after taking persistMu).
func TestConcurrentRecordPushesKeepCacheConsistent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "records.cache")
	rs := NewRecordStore()
	if _, err := rs.SetCachePath(path); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 25; i++ {
		i := i
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = rs.SetRecords([]control.RecordEntry{{
				Domain: "g.lan", Type: "A", Value: "10.0.0." + strconv.Itoa(i%250+1),
			}})
		}()
		go func() {
			defer wg.Done()
			_ = rs.SetClientGroups([]control.ClientGroup{{
				ID:       "g" + strconv.Itoa(i),
				Networks: []string{"10." + strconv.Itoa(i%250) + ".0.0/16"},
				Records:  []control.RecordEntry{{Domain: "n" + strconv.Itoa(i) + ".lan", Type: "A", Value: "10.0.0.5"}},
			}})
		}()
	}
	wg.Wait()
	fresh := NewRecordStore()
	if _, err := fresh.SetCachePath(path); err != nil {
		t.Fatal(err)
	}
	if fresh.Hash() != rs.Hash() {
		t.Errorf("cached records hash = %d, live = %d", fresh.Hash(), rs.Hash())
	}
	if fresh.GroupsHash() != rs.GroupsHash() {
		t.Errorf("cached groups hash = %d, live = %d", fresh.GroupsHash(), rs.GroupsHash())
	}
}

// SetClientGroups must own its input slices: compiled groups are read on the
// query path long after the push returns.
func TestSetClientGroupsOwnsItsSlices(t *testing.T) {
	rs := NewRecordStore()
	groups := []control.ClientGroup{{
		ID:       "lan",
		Networks: []string{"10.0.0.0/8"},
		Records:  []control.RecordEntry{{Domain: "x.lan", Type: "A", Value: "10.0.0.1"}},
	}}
	mustGroups(t, rs, groups)
	groups[0].Networks[0] = "192.168.0.0/16"
	groups[0].Records[0].Value = "10.9.9.9"
	resp, ok := rs.LookupFor(q(t, "x.lan.", dns.TypeA), net.IPv4(10, 0, 0, 1), "", false)
	if !ok {
		t.Fatal("caller mutation changed the live group network")
	}
	if got := aIP(t, resp); got != "10.0.0.1" {
		t.Errorf("caller mutation changed the live record: %q", got)
	}
}

// "!id" subtracts one DoH client from the group; everyone else still matches,
// and the excluded client falls through to the fleet-wide records.
func TestGroupExcludesDoHClient(t *testing.T) {
	rs := NewRecordStore()
	if err := rs.SetRecords([]control.RecordEntry{{Domain: "nas.lan", Type: "A", Value: "203.0.113.10"}}); err != nil {
		t.Fatal(err)
	}
	mustGroups(t, rs, []control.ClientGroup{{
		ID:       "all-doh",
		Networks: []string{"*"},
		Clients:  []string{"*", "!kids"},
		Records:  []control.RecordEntry{{Domain: "nas.lan", Type: "A", Value: "198.51.100.10"}},
	}})
	ip := net.IPv4(192, 168, 1, 5)

	resp, ok := rs.LookupFor(q(t, "nas.lan.", dns.TypeA), ip, "phone", true)
	if !ok || aIP(t, resp) != "198.51.100.10" {
		t.Fatalf("non-excluded DoH client = %v, want the group value", resp)
	}
	resp, ok = rs.LookupFor(q(t, "nas.lan.", dns.TypeA), ip, "kids", true)
	if !ok || aIP(t, resp) != "203.0.113.10" {
		t.Fatalf("excluded DoH client = %v, want the fleet-wide value", resp)
	}
	// The all-DoH group is DoH-only, so plain DNS still uses the global record.
	resp, ok = rs.LookupFor(q(t, "nas.lan.", dns.TypeA), ip, "", false)
	if !ok || aIP(t, resp) != "203.0.113.10" {
		t.Fatalf("plain client = %v, want the fleet-wide value", resp)
	}
}

// "!CIDR" subtracts a source address from the group.
func TestGroupExcludesIP(t *testing.T) {
	rs := NewRecordStore()
	if err := rs.SetRecords([]control.RecordEntry{{Domain: "nas.lan", Type: "A", Value: "203.0.113.10"}}); err != nil {
		t.Fatal(err)
	}
	mustGroups(t, rs, []control.ClientGroup{{
		ID:       "lan",
		Networks: []string{"10.0.0.0/8", "!10.0.0.50/32"},
		Records:  []control.RecordEntry{{Domain: "nas.lan", Type: "A", Value: "10.0.0.1"}},
	}})
	resp, ok := rs.LookupFor(q(t, "nas.lan.", dns.TypeA), net.IPv4(10, 0, 0, 5), "", false)
	if !ok || aIP(t, resp) != "10.0.0.1" {
		t.Fatalf("included IP = %v, want the group value", resp)
	}
	resp, ok = rs.LookupFor(q(t, "nas.lan.", dns.TypeA), net.IPv4(10, 0, 0, 50), "", false)
	if !ok || aIP(t, resp) != "203.0.113.10" {
		t.Fatalf("excluded IP = %v, want the fleet-wide value", resp)
	}
}

// An exclusion belongs to one group: another group can still select the
// excluded client.
func TestGroupExclusionIsPerGroup(t *testing.T) {
	rs := NewRecordStore()
	mustGroups(t, rs, []control.ClientGroup{
		{ID: "a", Networks: []string{"10.0.0.0/8"}, Clients: []string{"!kids"}, Records: []control.RecordEntry{{Domain: "x.lan", Type: "A", Value: "10.0.0.1"}}},
		{ID: "b", Networks: []string{"10.0.0.0/8"}, Clients: []string{"kids"}, Records: []control.RecordEntry{{Domain: "x.lan", Type: "A", Value: "10.0.0.2"}}},
	})
	ip := net.IPv4(10, 0, 0, 5)
	resp, ok := rs.LookupFor(q(t, "x.lan.", dns.TypeA), ip, "kids", true)
	if !ok || aIP(t, resp) != "10.0.0.2" {
		t.Fatalf("excluded-from-A client = %v, want group B's value", resp)
	}
	resp, ok = rs.LookupFor(q(t, "x.lan.", dns.TypeA), ip, "phone", true)
	if !ok || aIP(t, resp) != "10.0.0.1" {
		t.Fatalf("other client = %v, want group A's value", resp)
	}
}
