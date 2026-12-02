package control

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/twobip/BlipDNS/internal/blocklist"
	"github.com/twobip/BlipDNS/internal/cache"
	"github.com/twobip/BlipDNS/internal/filter"
)

// fakeGroupController records every group push and serves reads from it,
// mirroring the contract dnsserver.RecordStore implements.
type fakeGroupController struct {
	mu     sync.Mutex
	groups []ClientGroup
	fail   error
}

func (f *fakeGroupController) SetClientGroups(groups []ClientGroup) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	f.groups = CloneClientGroups(groups)
	return nil
}

func (f *fakeGroupController) GetClientGroups() ([]ClientGroup, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return CloneClientGroups(f.groups), nil
}

func (f *fakeGroupController) GroupsHash() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return ClientGroupsHash(f.groups)
}

func TestClientGroupsEndpoint(t *testing.T) {
	gc := &fakeGroupController{}
	srv := NewServerWithBlocklist("tok", filter.NewStore(nil), cache.New(0, 0), &Counters{}, "blipd/test", blocklist.New())
	srv.SetClientGroupController(gc)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	authReq := func(method, body string) *http.Response {
		req, _ := http.NewRequest(method, ts.URL+"/api/v1/clientgroups", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer tok")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// unauthenticated -> 401
	ureq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/clientgroups", nil)
	uresp, err := http.DefaultClient.Do(ureq)
	if err != nil {
		t.Fatal(err)
	}
	uresp.Body.Close()
	if uresp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", uresp.StatusCode)
	}

	// GET reports an empty list (not null) initially.
	resp := authReq(http.MethodGet, "")
	var got ClientGroupsResponse
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(got.Groups) != 0 {
		t.Fatalf("initial groups = %d, want 0", len(got.Groups))
	}

	// PUT installs groups with their records.
	groups := []ClientGroup{
		{
			ID:       "lan",
			Name:     "LAN clients",
			Networks: []string{"192.168.1.0/24"},
			Clients:  []string{"kids-tablet"},
			Records: []RecordEntry{
				{Domain: "nas.lan", Type: "A", Value: "192.168.1.10", TTL: 60},
			},
		},
	}
	body, _ := json.Marshal(SetClientGroupsRequest{Groups: groups})
	resp = authReq(http.MethodPut, string(body))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT status = %d, want 200", resp.StatusCode)
	}
	resp.Body.Close()

	resp = authReq(http.MethodGet, "")
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(got.Groups) != 1 || got.Groups[0].ID != "lan" || len(got.Groups[0].Records) != 1 {
		t.Fatalf("groups after PUT = %+v", got.Groups)
	}

	// stats report the group hash so the controller can converge.
	sreq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/stats", nil)
	sreq.Header.Set("Authorization", "Bearer tok")
	sresp, err := http.DefaultClient.Do(sreq)
	if err != nil {
		t.Fatal(err)
	}
	var st StatsResponse
	if err := json.NewDecoder(sresp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	sresp.Body.Close()
	if st.GroupsHash != ClientGroupsHash(groups) {
		t.Errorf("stats groups_hash = %d, want %d", st.GroupsHash, ClientGroupsHash(groups))
	}
	if st.RecordsHash != 0 {
		t.Errorf("stats records_hash = %d, want 0 (groups must not leak into it)", st.RecordsHash)
	}

	// A bad group is rejected before it reaches the store (one bad group must
	// not brick the rest of the push), and the live set is unchanged.
	bad := `{"groups":[{"id":"broken","networks":["nope"],"records":[]}]}`
	resp = authReq(http.MethodPut, bad)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("bad group PUT status = %d, want 400", resp.StatusCode)
	}
	resp.Body.Close()
	resp = authReq(http.MethodGet, "")
	json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	if len(got.Groups) != 1 {
		t.Errorf("rejected push changed live groups: %+v", got.Groups)
	}

	// DELETE clears.
	resp = authReq(http.MethodDelete, "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE status = %d, want 200", resp.StatusCode)
	}
	gc.mu.Lock()
	left := len(gc.groups)
	gc.mu.Unlock()
	if left != 0 {
		t.Errorf("groups after DELETE = %d, want 0", left)
	}
}

func TestClientGroupsEndpointUnavailable(t *testing.T) {
	srv := NewServerWithBlocklist("tok", filter.NewStore(nil), cache.New(0, 0), &Counters{}, "blipd/test", blocklist.New())
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/clientgroups", nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("nil controller status = %d, want 503", resp.StatusCode)
	}
}

func TestValidateClientGroup(t *testing.T) {
	valid := ClientGroup{
		ID:       "lan",
		Networks: []string{"192.168.1.0/24"},
		Records:  []RecordEntry{{Domain: "nas.lan", Type: "A", Value: "192.168.1.10"}},
	}
	if err := ValidateClientGroup(valid); err != nil {
		t.Fatalf("valid group rejected: %v", err)
	}
	// "*" is a valid network and a valid DoH-client selector.
	for _, g := range []ClientGroup{
		{ID: "all", Networks: []string{"*"}},
		{ID: "all-doh", Networks: []string{"*"}, Clients: []string{"*"}},
		{ID: "all-doh-prefix", Networks: []string{"*"}, Clients: []string{"/dns-query/*"}},
		{ID: "mixed", Networks: []string{"192.168.1.0/24", "*"}},
		{ID: "scoped", Networks: []string{"192.168.1.0/24"}, Clients: []string{"kids", "/dns-query/phone"}},
		{ID: "flat-v4", Networks: []string{"0.0.0.0/0"}},
		{ID: "flat-v6", Networks: []string{"::/0"}},
		{ID: "except-net", Networks: []string{"*", "!10.0.0.0/8"}},
		{ID: "except-id", Networks: []string{"192.168.1.0/24"}, Clients: []string{"!kids"}},
		{ID: "except-both", Networks: []string{"*"}, Clients: []string{"*", "!kids"}},
		{ID: "exclude-only-client", Networks: []string{"192.168.1.0/24"}, Clients: []string{"!kids"}},
	} {
		if err := ValidateClientGroup(g); err != nil {
			t.Errorf("star group %q rejected: %v", g.ID, err)
		}
	}
	manyNets := make([]string, 257)
	for i := range manyNets {
		manyNets[i] = "10.0.0.0/8"
	}
	manyClients := make([]string, 257)
	for i := range manyClients {
		manyClients[i] = "device"
	}
	bad := []ClientGroup{
		{ID: "", Networks: []string{"192.168.1.0/24"}},
		{ID: "has space", Networks: []string{"192.168.1.0/24"}},
		{ID: "no-nets"},
		{ID: "bad-net", Networks: []string{"192.168.1.0"}},
		{ID: "empty-client", Networks: []string{"192.168.1.0/24"}, Clients: []string{" "}},
		// An ID that can never arrive as a /dns-query segment would silently
		// widen the group to its whole network, so reject it at input.
		{ID: "space-client", Networks: []string{"192.168.1.0/24"}, Clients: []string{"kids tablet"}},
		{ID: "slash-client", Networks: []string{"192.168.1.0/24"}, Clients: []string{"kids/tablet"}},
		{ID: "long-client", Networks: []string{"192.168.1.0/24"}, Clients: []string{strings.Repeat("a", 65)}},
		{ID: "prefix-only", Networks: []string{"192.168.1.0/24"}, Clients: []string{"/dns-query/"}},
		// "*" already matches every address; a specific ID cannot scope it.
		{ID: "star-with-id", Networks: []string{"*"}, Clients: []string{"kids"}},
		{ID: "star-mixed", Networks: []string{"192.168.1.0/24", "*"}, Clients: []string{"kids"}},
		// "/0" is "every address" spelled as a CIDR and must hit the same guard.
		{ID: "flat-v4-with-id", Networks: []string{"0.0.0.0/0"}, Clients: []string{"kids"}},
		{ID: "flat-v6-with-id", Networks: []string{"::/0"}, Clients: []string{"kids"}},
		{ID: "too-many-nets", Networks: manyNets},
		{ID: "too-many-clients", Networks: []string{"192.168.1.0/24"}, Clients: manyClients},
		// Exclusions are values, not catch-alls: a bare "!" or "!*" is invalid.
		{ID: "bare-bang-net", Networks: []string{"!"}},
		{ID: "bang-star-net", Networks: []string{"!*"}},
		{ID: "only-exclude-net", Networks: []string{"!10.0.0.0/8"}},
		{ID: "bare-bang-client", Networks: []string{"*"}, Clients: []string{"!"}},
		{ID: "bang-star-client", Networks: []string{"*"}, Clients: []string{"!*"}},
		{ID: "bad-exclude-client", Networks: []string{"192.168.1.0/24"}, Clients: []string{"!bad/id"}},
		{ID: "space-exclude-client", Networks: []string{"192.168.1.0/24"}, Clients: []string{"!kid s"}},
		{ID: "bad-rec", Networks: []string{"192.168.1.0/24"}, Records: []RecordEntry{{Domain: "x.lan", Type: "A", Value: "not-an-ip"}}},
	}
	for i, g := range bad {
		if err := ValidateClientGroup(g); err == nil {
			t.Errorf("case %d (%q): expected error, got nil", i, g.ID)
		}
	}
	if err := ValidateClientGroups([]ClientGroup{valid, valid}); err == nil {
		t.Error("duplicate group IDs accepted")
	}
}

// Per-group and whole-push caps are enforced so one push cannot make every
// DNS query scan an unbounded selector table.
func TestValidateClientGroupsTotalCaps(t *testing.T) {
	// 17 groups x 256 networks = 4352, above the 4096 total.
	groups := make([]ClientGroup, 17)
	nets := make([]string, 256)
	for i := range nets {
		nets[i] = "10.0.0.0/8"
	}
	clients := make([]string, 256)
	for i := range clients {
		clients[i] = "device"
	}
	for i := range groups {
		groups[i] = ClientGroup{ID: fmt.Sprintf("g%d", i), Networks: nets}
	}
	if err := ValidateClientGroups(groups); err == nil {
		t.Error("total network cap not enforced")
	}
	for i := range groups {
		groups[i] = ClientGroup{ID: fmt.Sprintf("g%d", i), Networks: []string{"10.0.0.0/8"}, Clients: clients}
	}
	if err := ValidateClientGroups(groups); err == nil {
		t.Error("total DoH client cap not enforced")
	}

	// Group-count cap.
	many := make([]ClientGroup, maxClientGroups+1)
	for i := range many {
		many[i] = ClientGroup{ID: fmt.Sprintf("g%d", i), Networks: []string{"10.0.0.0/8"}}
	}
	if err := ValidateClientGroups(many); err == nil {
		t.Error("group count cap not enforced")
	}

	// Total record cap: 51 x 1000 = 51k > 50k (one shared valid slice).
	recs := make([]RecordEntry, 1000)
	for i := range recs {
		recs[i] = RecordEntry{Domain: "x.lan", Type: "A", Value: "10.0.0.1"}
	}
	recGroups := make([]ClientGroup, 51)
	for i := range recGroups {
		recGroups[i] = ClientGroup{ID: fmt.Sprintf("r%d", i), Networks: []string{"10.0.0.0/8"}, Records: recs}
	}
	if err := ValidateClientGroups(recGroups); err == nil {
		t.Error("total record cap not enforced")
	}
}

func TestClientGroupsHashStable(t *testing.T) {
	a := ClientGroup{ID: "a", Name: "A", Networks: []string{"10.0.0.0/8", "192.168.0.0/16"}, Clients: []string{"Phone", "/dns-query/laptop"},
		Records: []RecordEntry{{Domain: "x.lan", Type: "A", Value: "10.0.0.1"}, {Domain: "y.lan", Type: "A", Value: "10.0.0.2"}}}
	b := ClientGroup{ID: "b", Name: "B", Networks: []string{"172.16.0.0/12"}}
	h1 := ClientGroupsHash([]ClientGroup{a, b})
	// Reverse groups, networks, clients and records: same view, same hash.
	a2 := a
	a2.Networks = []string{"192.168.0.0/16", "10.0.0.0/8"}
	a2.Clients = []string{"/dns-query/laptop", "phone"}
	a2.Records = []RecordEntry{a.Records[1], a.Records[0]}
	h2 := ClientGroupsHash([]ClientGroup{b, a2})
	if h1 != h2 {
		t.Errorf("order-dependent hash: %d vs %d", h1, h2)
	}
	if h1 == ClientGroupsHash([]ClientGroup{b}) {
		t.Error("hash did not change when a group was removed")
	}
	// Display-only renames must not force a fleet-wide re-push.
	renamed := a2
	renamed.Name = "Renamed"
	if got := ClientGroupsHash([]ClientGroup{b, renamed}); got != h1 {
		t.Errorf("name changed the hash: %d vs %d", got, h1)
	}
	// Matching is whitespace- and prefix-tolerant; the hash must agree.
	loose := a2
	loose.Networks = []string{" 192.168.0.0/16 ", "10.0.0.0/8"}
	loose.Clients = []string{"/dns-query/PHONE", " laptop "}
	if got := ClientGroupsHash([]ClientGroup{b, loose}); got != h1 {
		t.Errorf("whitespace/prefix changed the hash: %d vs %d", got, h1)
	}
	// Equivalent CIDR spellings and duplicates are the same view.
	x := ClientGroup{ID: "x", Networks: []string{"10.0.0.1/24"}}
	y := ClientGroup{ID: "x", Networks: []string{"10.0.0.0/24", "10.0.0.0/24"}}
	if ClientGroupsHash([]ClientGroup{x}) != ClientGroupsHash([]ClientGroup{y}) {
		t.Error("equivalent CIDR spellings hashed differently")
	}
	// Equivalent client-ID spellings are one selector, not three.
	c1 := ClientGroup{ID: "c", Networks: []string{"10.0.0.0/8"}, Clients: []string{"kids"}}
	c2 := ClientGroup{ID: "c", Networks: []string{"10.0.0.0/8"}, Clients: []string{"kids", "KIDS", "/dns-query/kids"}}
	if ClientGroupsHash([]ClientGroup{c1}) != ClientGroupsHash([]ClientGroup{c2}) {
		t.Error("equivalent client IDs hashed differently")
	}
	// Exclusions canonicalize too, but never collide with an inclusion.
	e1 := ClientGroup{ID: "e", Networks: []string{"*", "!10.0.0.1/24"}, Clients: []string{"*", "!KIDS"}}
	e2 := ClientGroup{ID: "e", Networks: []string{"*", "!10.0.0.0/24", "!10.0.0.0/24"}, Clients: []string{"*", "!/dns-query/kids"}}
	if ClientGroupsHash([]ClientGroup{e1}) != ClientGroupsHash([]ClientGroup{e2}) {
		t.Error("equivalent exclusions hashed differently")
	}
	inc := ClientGroup{ID: "e", Networks: []string{"*", "10.0.0.0/24"}, Clients: []string{"*", "kids"}}
	if ClientGroupsHash([]ClientGroup{e1}) == ClientGroupsHash([]ClientGroup{inc}) {
		t.Error("exclusion collided with an inclusion in the hash")
	}
	if ClientGroupsHash(nil) != 0 {
		t.Error("empty group set should hash to 0")
	}
}
