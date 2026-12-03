package filter

import (
	"net"
	"testing"
)

func mustIP(s string) net.IP { return net.ParseIP(s) }

// A bare "*" entry is skipped (loudly): it must never silently fail open
// nor match anything.
func TestBareStarMatchesNothing(t *testing.T) {
	s := NewStore(nil)
	if err := s.SetPolicy(&Policy{
		ID:       "p",
		Networks: []string{"10.0.0.0/8"},
		Block:    []string{"*"},
	}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"anything.test", "a.b.c"} {
		if blocked, _, _, _ := s.Classify(mustIP("10.1.2.3"), "", name); blocked {
			t.Errorf("Classify(*, %s) = blocked, want allow (bare * matches nothing)", name)
		}
	}
}

func TestSuffixAndWildcard(t *testing.T) {
	p := &Policy{
		ID:       "p",
		Networks: []string{"10.0.0.0/8"},
		Block:    []string{"ads.example.com", "*.tracker.net"},
		Allow:    []string{"good.tracker.net"},
	}
	s := NewStore(nil)
	if err := s.SetPolicy(p); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		ip   string
		name string
		want bool
	}{
		{"10.1.2.3", "ads.example.com", true},
		{"10.1.2.3", "sub.ads.example.com", true}, // subdomain of blocked root
		{"10.1.2.3", "tracker.net", false},        // *. only matches subdomains
		{"10.1.2.3", "a.tracker.net", true},       // wildcard subdomain
		{"10.1.2.3", "good.tracker.net", false},   // allowlist overrides block
		{"192.168.1.1", "ads.example.com", false}, // outside policy network -> default (none) = allow
	}
	for _, c := range cases {
		blocked, _, _, _ := s.Classify(mustIP(c.ip), "", c.name)
		if blocked != c.want {
			t.Errorf("Classify(%s,%s)=%v want %v", c.ip, c.name, blocked, c.want)
		}
	}
}

func TestClientIDRequiresNetwork(t *testing.T) {
	p := &Policy{
		ID:       "kids",
		Networks: []string{"10.0.0.0/8"},
		Clients:  []string{"kid"},
		Block:    []string{"games.example.com"},
	}
	s := NewStore(nil)
	if err := s.SetPolicy(p); err != nil {
		t.Fatal(err)
	}
	if blocked, _, _, _ := s.Classify(mustIP("10.1.2.3"), "kid", "games.example.com"); !blocked {
		t.Error("in-network client-ID should match its policy")
	}
	// A self-asserted DoH client-ID from outside the policy's networks must
	// not select it — otherwise anyone could claim a permissive ID to escape
	// their network's policy.
	if blocked, _, _, _ := s.Classify(mustIP("192.168.1.1"), "kid", "games.example.com"); blocked {
		t.Error("out-of-network client-ID must not select the policy")
	}
}

func TestAllowed(t *testing.T) {
	p := &Policy{
		ID:       "p",
		Networks: []string{"10.0.0.0/8"},
		Allow:    []string{"good.example.com", "*.trusted.net", "sub.allow.com"},
		Block:    []string{"bad.example.com"},
	}
	s := NewStore(nil)
	if err := s.SetPolicy(p); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		ip     string
		client string
		name   string
		want   bool
	}{
		{"10.1.2.3", "", "good.example.com", true},
		{"10.1.2.3", "", "sub.good.example.com", true}, // suffix match
		{"10.1.2.3", "", "a.trusted.net", true},        // wildcard subdomain
		{"10.1.2.3", "", "trusted.net", false},         // *. doesn't match the root itself
		{"10.1.2.3", "", "sub.allow.com", true},
		{"10.1.2.3", "", "bad.example.com", false},           // blocked, not allowed
		{"192.168.1.1", "", "good.example.com", false},       // outside the policy network
		{"10.1.2.3", "any-client", "good.example.com", true}, // network-only policy applies regardless of client ID
	}
	for _, c := range cases {
		if got := s.Allowed(mustIP(c.ip), c.client, c.name); got != c.want {
			t.Errorf("Allowed(%s,%q,%s)=%v want %v", c.ip, c.client, c.name, got, c.want)
		}
	}

	// A client-ID-scoped policy's allowlist applies only to its clients (and
	// only from inside its networks — an ID is self-asserted, so it does not
	// carry authority on its own).
	cp := &Policy{
		ID:       "phone",
		Networks: []string{"10.0.0.0/8"},
		Clients:  []string{"phone", "tablet"},
		Allow:    []string{"time.nist.gov"},
	}
	if err := s.SetPolicy(cp); err != nil {
		t.Fatal(err)
	}
	if got := s.Allowed(mustIP("10.1.2.3"), "phone", "time.nist.gov"); !got {
		t.Errorf("Allowed(client=phone, time.nist.gov)=false, want true")
	}
	if got := s.Allowed(mustIP("10.1.2.3"), "other", "time.nist.gov"); got {
		t.Errorf("Allowed(client=other, time.nist.gov)=true, want false")
	}
}

func TestClientIDPolicy(t *testing.T) {
	p := &Policy{
		ID:       "phone",
		Networks: []string{"203.0.113.0/24"},
		Clients:  []string{"phone", "tablet"},
		Block:    []string{"ads.example.com"},
	}
	s := NewStore(nil)
	if err := s.SetPolicy(p); err != nil {
		t.Fatal(err)
	}
	// Inside the policy's networks the client ID selects the policy.
	if blocked, _, _, _ := s.Classify(mustIP("203.0.113.7"), "phone", "ads.example.com"); !blocked {
		t.Error("client 'phone' should be blocked")
	}
	if blocked, _, _, _ := s.Classify(mustIP("203.0.113.7"), "tablet", "ads.example.com"); !blocked {
		t.Error("client 'tablet' should be blocked")
	}
	// An unknown client ID from outside the policy's networks falls back to
	// the default (no block).
	if blocked, _, _, _ := s.Classify(mustIP("198.51.100.7"), "", "ads.example.com"); blocked {
		t.Error("unknown client should not be blocked")
	}
	if blocked, _, _, _ := s.Classify(mustIP("198.51.100.7"), "desktop", "ads.example.com"); blocked {
		t.Error("unknown client id should not be blocked")
	}
}

// KnowsClientID distinguishes a name no policy claims (safe to display
// as-is) from a claimed-but-unscoped one (must stay "unverified-id").
func TestKnowsClientID(t *testing.T) {
	s := NewStore(&Policy{ID: "default", Networks: []string{"192.168.1.0/24"}, Clients: []string{"laptop"}})
	if err := s.SetPolicy(&Policy{ID: "kids", Networks: []string{"10.0.0.0/8"}, Clients: []string{"kids-tablet"}}); err != nil {
		t.Fatal(err)
	}
	// The optional "/dns-query/" prefix folds to the same ID, so config and
	// runtime spellings cannot disagree (see FoldClientID).
	for _, id := range []string{"laptop", "kids-tablet", "/dns-query/laptop"} {
		if !s.KnowsClientID(id) {
			t.Errorf("KnowsClientID(%q) = false, want true", id)
		}
	}
	for _, id := range []string{"", "testmac"} {
		if s.KnowsClientID(id) {
			t.Errorf("KnowsClientID(%q) = true, want false", id)
		}
	}
}

// Client IDs listed on the DEFAULT policy must verify like any other
// policy: a fleet-wide default carrying per-device IDs is the common simple
// setup, and the verified-only log identity turned every such client into
// "unverified-id".
func TestDefaultPolicyClientIDsVerify(t *testing.T) {
	def := &Policy{ID: "default", Networks: []string{"192.168.1.0/24"}, Clients: []string{"laptop", "phone"}}
	s := NewStore(def)
	if !s.ClientIDSelected(mustIP("192.168.1.10"), "laptop") {
		t.Error("default-policy client ID inside its networks should verify")
	}
	if s.ClientIDSelected(mustIP("10.9.9.9"), "laptop") {
		t.Error("default-policy client ID outside its networks must not verify")
	}
	// Same via SetDefault after construction.
	s2 := NewStore(nil)
	s2.SetDefault(def)
	if !s2.ClientIDSelected(mustIP("192.168.1.10"), "phone") {
		t.Error("SetDefault client ID inside its networks should verify")
	}
	// Clearing the default un-indexes its IDs.
	s2.SetDefault(nil)
	if s2.ClientIDSelected(mustIP("192.168.1.10"), "phone") {
		t.Error("cleared default must not verify IDs")
	}
}

// A client-ID-only policy (no networks) must never match: the ID is
// self-asserted, so honouring it would let any source claim that policy —
// including an allowlist that overrides the global blocklist.
func TestClientIDWithoutNetworksDoesNotMatch(t *testing.T) {
	p := &Policy{ID: "kids", Clients: []string{"kids-tablet"}, Allow: []string{"ads.example.com"}, Block: []string{"games.example.com"}}
	s := NewStore(nil)
	if err := s.SetPolicy(p); err != nil {
		t.Fatal(err)
	}
	if blocked, _, _, _ := s.Classify(mustIP("198.51.100.9"), "kids-tablet", "games.example.com"); blocked {
		t.Error("nets-less client-ID policy must not select by ID alone")
	}
	if s.Allowed(mustIP("198.51.100.9"), "kids-tablet", "ads.example.com") {
		t.Error("nets-less client-ID policy must not grant its allowlist by ID alone")
	}
}

// The documented "/dns-query/<id>" spelling is accepted as well as the bare id.
func TestClientIDAcceptsDnsQueryPrefix(t *testing.T) {
	p := &Policy{ID: "kids", Networks: []string{"10.0.0.0/8"}, Clients: []string{"/dns-query/kids-tablet"}, Block: []string{"games.example.com"}}
	s := NewStore(nil)
	if err := s.SetPolicy(p); err != nil {
		t.Fatal(err)
	}
	if blocked, _, _, _ := s.Classify(mustIP("10.0.0.5"), "kids-tablet", "games.example.com"); !blocked {
		t.Error("client id written with the /dns-query/ prefix should still match")
	}
}

func TestClientIDBeatsNetwork(t *testing.T) {
	netp := &Policy{ID: "lan", Networks: []string{"192.168.1.0/24"}, Allow: []string{"ads.example.com"}}
	idp := &Policy{ID: "kids", Networks: []string{"192.168.1.128/25"}, Clients: []string{"kids"}, Block: []string{"ads.example.com"}}
	s := NewStore(nil)
	if err := s.SetPolicy(netp); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPolicy(idp); err != nil {
		t.Fatal(err)
	}
	// Inside the ID policy's network: the client ID selects it and blocks,
	// ahead of the wider network policy that would have allowed.
	if blocked, _, _, _ := s.Classify(mustIP("192.168.1.200"), "kids", "ads.example.com"); !blocked {
		t.Error("client ID should take precedence over network policy")
	}
	// Outside it, only the network policy applies (allow, no block).
	if blocked, _, _, _ := s.Classify(mustIP("192.168.1.5"), "", "ads.example.com"); blocked {
		t.Error("network policy should allow without client ID")
	}
}

func TestLongestPrefixWins(t *testing.T) {
	wide := &Policy{ID: "wide", Networks: []string{"10.0.0.0/8"}, Block: []string{"evil.com"}}
	narrow := &Policy{ID: "narrow", Networks: []string{"10.1.0.0/16"}, Allow: []string{"evil.com"}}
	s := NewStore(nil)
	if err := s.SetPolicy(wide); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPolicy(narrow); err != nil {
		t.Fatal(err)
	}
	// 10.1.x.x should hit narrow (allow) -> not blocked
	if blocked, _, _, _ := s.Classify(mustIP("10.1.2.3"), "", "evil.com"); blocked {
		t.Error("10.1.2.3 should be allowed by narrow policy")
	}
	// 10.2.x.x hits wide (block)
	if blocked, _, _, _ := s.Classify(mustIP("10.2.2.3"), "", "evil.com"); !blocked {
		t.Error("10.2.2.3 should be blocked by wide policy")
	}
}

func TestDefaultPolicy(t *testing.T) {
	def := &Policy{ID: "default", Block: []string{"malware.test"}}
	s := NewStore(def)
	// no per-client policy; default applies
	if blocked, _, _, _ := s.Classify(mustIP("172.16.0.1"), "", "malware.test"); !blocked {
		t.Error("default policy should block")
	}
	if blocked, _, _, _ := s.Classify(mustIP("172.16.0.1"), "", "ok.test"); blocked {
		t.Error("default policy should allow ok.test")
	}
}

func TestBlockAction(t *testing.T) {
	p := &Policy{ID: "p", Networks: []string{"10.0.0.0/8"}, Block: []string{"x.com"}, BlockAction: ActionRefused}
	s := NewStore(nil)
	if err := s.SetPolicy(p); err != nil {
		t.Fatal(err)
	}
	_, action, _, _ := s.Classify(mustIP("10.0.0.1"), "", "x.com")
	if action != ActionRefused {
		t.Errorf("action=%s want refused", action)
	}
}

func TestInvalidNetwork(t *testing.T) {
	s := NewStore(nil)
	if err := s.SetPolicy(&Policy{ID: "p", Networks: []string{"not-a-cidr"}}); err == nil {
		t.Error("expected error for invalid CIDR")
	}
}

func TestBlockSource(t *testing.T) {
	p := &Policy{
		ID:       "kids",
		Networks: []string{"192.168.1.0/24"},
		Block:    []string{"ads.example.com"},
		Allow:    []string{"allowed.example.com"},
	}
	s := NewStore(nil)
	if err := s.SetPolicy(p); err != nil {
		t.Fatal(err)
	}

	if got := s.BlockSource(mustIP("192.168.1.5"), "", "ads.example.com"); got != "policy:kids" {
		t.Errorf("BlockSource(blocked) = %q, want policy:kids", got)
	}
	if got := s.BlockSource(mustIP("192.168.1.5"), "", "allowed.example.com"); got != "" {
		t.Errorf("BlockSource(allowlisted) = %q, want empty", got)
	}
	if got := s.BlockSource(mustIP("192.168.1.5"), "", "plain.example.org"); got != "" {
		t.Errorf("BlockSource(not blocked) = %q, want empty", got)
	}
	if got := s.BlockSource(mustIP("10.9.9.9"), "", "ads.example.com"); got != "" {
		t.Errorf("BlockSource(outside network) = %q, want empty", got)
	}
}

func TestNormalizeNameStripsControlBytes(t *testing.T) {
	// Audit 2026-10-01 #11: qnames land in log lines, so CR/LF/NUL must not
	// survive normalization (log forging via forged qname).
	for _, tc := range []struct{ in, want string }{
		{"evil.example.\nInjected: x", "evil.example.injected: x"},
		{"EVIL\r\n.EXAMPLE.", "evil.example"},
		{"a\x00b.example.", "ab.example"},
		{"plain.example.", "plain.example"},
		{"UPPER.EXAMPLE.", "upper.example"},
	} {
		if got := NormalizeName(tc.in); got != tc.want {
			t.Errorf("NormalizeName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Audit 2026-10-01 #4: a self-asserted client ID must not outrank a more
// specific CIDR. On 10.9.0.5 with a strict /32, claiming an ID scoped to a
// broader /16 must still land in the /32.
func TestClientIDLosesToLongerPrefix(t *testing.T) {
	strict := &Policy{ID: "strict", Networks: []string{"10.9.0.5/32"}, Block: []string{"ads.example.com"}}
	broad := &Policy{ID: "guest", Networks: []string{"10.9.0.0/16"}, Clients: []string{"guest-tablet"}, Allow: []string{"ads.example.com"}}
	s := NewStore(nil)
	if err := s.SetPolicy(strict); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPolicy(broad); err != nil {
		t.Fatal(err)
	}
	if blocked, _, _, _ := s.Classify(mustIP("10.9.0.5"), "guest-tablet", "ads.example.com"); !blocked {
		t.Error("claimed ID in broader /16 escaped the stricter /32")
	}
	if src := s.BlockSource(mustIP("10.9.0.5"), "guest-tablet", "ads.example.com"); src != "policy:strict" {
		t.Errorf("BlockSource = %q, want policy:strict", src)
	}
	// The ID must not count as selected when its policy lost.
	if s.ClientIDSelected(mustIP("10.9.0.5"), "guest-tablet") {
		t.Error("ClientIDSelected = true for an ID whose policy lost to a longer prefix")
	}
	// Sanity: the broad policy still governs its other addresses, where it
	// is the longest match.
	if blocked, _, _, _ := s.Classify(mustIP("10.9.1.7"), "guest-tablet", "ads.example.com"); blocked {
		t.Error("broad /16 allowlist must still apply off the /32")
	}
	if !s.ClientIDSelected(mustIP("10.9.1.7"), "guest-tablet") {
		t.Error("ClientIDSelected = false where the ID policy is the longest match")
	}
}

// Between equally specific CIDR matches the client ID breaks the tie.
func TestClientIDBreaksEqualPrefixTie(t *testing.T) {
	a := &Policy{ID: "a", Networks: []string{"10.9.0.0/24"}, Block: []string{"ads.example.com"}}
	b := &Policy{ID: "b", Networks: []string{"10.9.0.0/24"}, Clients: []string{"bravo"}, Allow: []string{"ads.example.com"}}
	s := NewStore(nil)
	if err := s.SetPolicy(a); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPolicy(b); err != nil {
		t.Fatal(err)
	}
	if blocked, _, _, _ := s.Classify(mustIP("10.9.0.9"), "bravo", "ads.example.com"); blocked {
		t.Error("tied /24s: claimed ID should select its own policy's allowlist")
	}
	if src := s.BlockSource(mustIP("10.9.0.9"), "bravo", "ads.example.com"); src != "" {
		t.Errorf("BlockSource = %q, want empty (allowed by tied ID policy)", src)
	}
}
