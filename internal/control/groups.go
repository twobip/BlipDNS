package control

import (
	"fmt"
	"hash/fnv"
	"net"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/twobip/BlipDNS/internal/filter"
)

// maxClientGroups caps one push so a misconfigured controller cannot exhaust
// blipd memory. Far above any realistic fleet view count.
const maxClientGroups = 1000

// maxGroupRecords caps the records in one client group (the fleet-wide
// records have their own cap in dnsserver).
const maxGroupRecords = 10000

// maxTotalGroupRecords caps a whole groups push so a controller bug (or a
// hostile authenticated peer) cannot multiply the per-group cap by the group
// cap and exhaust blipd memory. The management API's 2 MiB request-body cap
// is the practical transport bound; these limits only define what is valid
// once a body is accepted.
const maxTotalGroupRecords = 50000

// maxGroupIDLen bounds the internal group ID.
const maxGroupIDLen = 64

// maxGroupNetworks / maxGroupClients bound one group's selector lists, and
// the totals bound a whole push. groupFor scans every network of every group
// on each DNS query, so an uncapped list is a per-query CPU (and memory) DoS
// surface, not just a config-size problem.
const (
	maxGroupNetworks      = 256
	maxGroupClients       = 256
	maxTotalGroupNetworks = 4096
	maxTotalGroupClients  = 4096
)

// ValidateClientGroup reports whether g is a servable client group: a unique
// non-empty ID of [A-Za-z0-9._-], an optional display name, at least one
// positive network in Networks (a CIDR or "*" for every source address; a
// group with no network could never match, since a DoH client ID only breaks
// ties inside a matching network), non-empty client IDs when any are listed
// ("*" selects every DoH client), and valid record entries. Both blipd (push
// backstop) and blipc (input boundary, so one bad group fails the API call
// instead of bricking every instance push) use this.
//
// A network or client ID prefixed with "!" is an exclusion: it subtracts a
// client from this group (which then falls through to the next group, or to
// the fleet-wide records). Exclusions never grant access, so they do not
// weaken the "*"+/specific-ID scope guard below.
func ValidateClientGroup(g ClientGroup) error {
	id := strings.TrimSpace(g.ID)
	if id == "" {
		return fmt.Errorf("empty group id")
	}
	if len(id) > maxGroupIDLen {
		return fmt.Errorf("group id %q too long", g.ID)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return fmt.Errorf("invalid group id %q (want letters, digits, '-', '_', '.')", g.ID)
	}
	// Errors name the operator-visible label when there is one: the internal
	// ID the UI generates is meaningless in a toast.
	label := strings.TrimSpace(g.Name)
	if label == "" {
		label = id
	}
	if utf8.RuneCountInString(g.Name) > 80 {
		return fmt.Errorf("group %q name too long (max 80 characters)", label)
	}
	if len(g.Networks) > maxGroupNetworks {
		return fmt.Errorf("group %q: too many networks: %d > %d", label, len(g.Networks), maxGroupNetworks)
	}
	if len(g.Clients) > maxGroupClients {
		return fmt.Errorf("group %q: too many DoH client ids: %d > %d", label, len(g.Clients), maxGroupClients)
	}
	anyNetwork := false
	positiveNets := 0
	for _, raw := range g.Networks {
		n, exclude, err := splitGroupEntry(raw)
		if err != nil {
			return fmt.Errorf("group %q network: %w", label, err)
		}
		if n == "*" {
			if exclude {
				return fmt.Errorf("group %q: \"!*\" is not a valid network exclusion", label)
			}
			positiveNets++
			anyNetwork = true
			continue
		}
		_, ipnet, err := parseCIDR(n)
		if err != nil {
			return fmt.Errorf("group %q: %w", label, err)
		}
		// A /0 is "every address" spelled as a CIDR; it must fall under the
		// same scope guard as "*" (0.0.0.0/0 for IPv4, ::/0 for IPv6).
		if ones, _ := ipnet.Mask.Size(); ones == 0 && !exclude {
			anyNetwork = true
		}
		if !exclude {
			positiveNets++
		}
	}
	if positiveNets == 0 {
		return fmt.Errorf("group %q has no client networks (use \"*\" for all clients)", label)
	}
	specificClient := false
	for _, raw := range g.Clients {
		c, exclude, err := splitGroupEntry(raw)
		if err != nil {
			return fmt.Errorf("group %q DoH client id: %w", label, err)
		}
		// Accept the documented "/dns-query/<id>" form; the path segment is
		// what the DoH listener actually yields. Fold before the "*" test so
		// "/dns-query/*" is the same selector as "*".
		id := filter.FoldClientID(c)
		if id == "*" {
			if exclude {
				return fmt.Errorf("group %q: \"!*\" is not a valid DoH client exclusion", label)
			}
			continue
		}
		if id == "" {
			return fmt.Errorf("group %q: empty DoH client id", label)
		}
		if !validClientID(id) {
			return fmt.Errorf("group %q: invalid DoH client id %q (want 1-64 of A-Z a-z 0-9 . _ -)", label, raw)
		}
		if !exclude {
			specificClient = true
		}
	}
	// A "*" network already matches every source address. Adding a specific
	// DoH ID cannot scope it (the ID is self-asserted and only breaks ties),
	// so the group would be readable by any DoH client that knows the ID.
	// Refuse the trap instead of shipping a public view the operator thinks
	// is private; "*" plus "*" (all DoH) is still allowed.
	if anyNetwork && specificClient {
		return fmt.Errorf("group %q: a \"*\" or /0 network cannot be scoped by a specific DoH client id; use a narrower CIDR, or \"*\" for all DoH clients", label)
	}
	if len(g.Records) > maxGroupRecords {
		return fmt.Errorf("group %q: too many records: %d > %d", label, len(g.Records), maxGroupRecords)
	}
	for i, r := range g.Records {
		if err := ValidateRecordEntry(r); err != nil {
			return fmt.Errorf("group %q record %d: %w", label, i, err)
		}
	}
	return nil
}

// splitGroupEntry strips an optional leading "!" exclusion marker and trims
// the value. An empty value (a bare "!") is rejected; whitespace inside the
// value is rejected so a UI token like "! kids" fails loudly instead of
// becoming a magic two-token exclusion.
func splitGroupEntry(raw string) (value string, exclude bool, err error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "!") {
		exclude = true
		s = strings.TrimSpace(s[1:])
	}
	if s == "" {
		return "", exclude, fmt.Errorf("empty entry %q", raw)
	}
	if strings.ContainsAny(s, " \t") {
		return "", exclude, fmt.Errorf("whitespace in entry %q (write !value)", raw)
	}
	return s, exclude, nil
}

// parseCIDR parses one network entry with an operator-facing error. Unlike a
// filter policy's networks (which may be scoped with an optional DoH client
// ID), a group needs at least one concrete CIDR to ever match a client.
func parseCIDR(s string) (net.IP, *net.IPNet, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil, fmt.Errorf("empty network")
	}
	ip, n, err := net.ParseCIDR(s)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid network %q (want CIDR, e.g. 192.168.1.0/24, or \"*\" for all): %w", s, err)
	}
	return ip, n, nil
}

// validClientID mirrors dnsserver.clientIDFromPath: only these characters can
// ever arrive as a /dns-query/<id> segment. An ID outside this set could never
// be asserted, so a group scoped by one would silently behave like its network
// view — fail at input instead.
func validClientID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// ValidateClientGroups validates a whole push: every group valid and no
// duplicate IDs. Duplicate IDs are rejected rather than silently merged so a
// controller bug cannot hide a view.
func ValidateClientGroups(groups []ClientGroup) error {
	if len(groups) > maxClientGroups {
		return fmt.Errorf("too many client groups: %d > %d", len(groups), maxClientGroups)
	}
	seen := make(map[string]struct{}, len(groups))
	totalRecords, totalNetworks, totalClients := 0, 0, 0
	for i, g := range groups {
		if err := ValidateClientGroup(g); err != nil {
			return fmt.Errorf("group %d: %w", i, err)
		}
		id := strings.TrimSpace(g.ID)
		if _, dup := seen[id]; dup {
			return fmt.Errorf("duplicate group id %q", id)
		}
		seen[id] = struct{}{}
		totalRecords += len(g.Records)
		totalNetworks += len(g.Networks)
		totalClients += len(g.Clients)
		if totalRecords > maxTotalGroupRecords {
			return fmt.Errorf("too many group records: more than %d", maxTotalGroupRecords)
		}
		if totalNetworks > maxTotalGroupNetworks {
			return fmt.Errorf("too many group networks: more than %d", maxTotalGroupNetworks)
		}
		if totalClients > maxTotalGroupClients {
			return fmt.Errorf("too many group DoH client ids: more than %d", maxTotalGroupClients)
		}
	}
	return nil
}

// CloneClientGroups returns a deep copy (networks, clients and records each
// own their backing array), so callers can hand a snapshot across locks.
func CloneClientGroups(groups []ClientGroup) []ClientGroup {
	if groups == nil {
		return nil
	}
	out := make([]ClientGroup, len(groups))
	for i, g := range groups {
		out[i] = ClientGroup{
			ID:       g.ID,
			Name:     g.Name,
			Networks: append([]string(nil), g.Networks...),
			Clients:  append([]string(nil), g.Clients...),
			Records:  append([]RecordEntry(nil), g.Records...),
		}
	}
	return out
}

// normalizeGroupNetwork canonicalizes one network entry for hashing, keeping
// the "!" exclusion marker so an exclusion never collides with an inclusion.
func normalizeGroupNetwork(raw string) string {
	s := strings.TrimSpace(raw)
	neg := strings.HasPrefix(s, "!")
	if neg {
		s = strings.TrimSpace(s[1:])
	}
	if s != "*" {
		if _, ipnet, err := net.ParseCIDR(s); err == nil {
			s = ipnet.String()
		}
	}
	if neg {
		return "!" + s
	}
	return s
}

// normalizeGroupClient canonicalizes one DoH client entry for hashing.
func normalizeGroupClient(raw string) string {
	s := strings.TrimSpace(raw)
	neg := strings.HasPrefix(s, "!")
	if neg {
		s = strings.TrimSpace(s[1:])
	}
	if s != "*" {
		s = filter.FoldClientID(s)
	}
	if neg {
		return "!" + s
	}
	return s
}

// ClientGroupsHash returns a stable checksum of a group set so the controller
// can detect drift after a restart (mirroring RecordsHash). Groups are sorted
// by ID and each network/client list is sorted before hashing, so a set is
// order-independent; group records reuse RecordsHash, which is already
// order-independent. An empty set hashes to 0.
func ClientGroupsHash(groups []ClientGroup) uint64 {
	if len(groups) == 0 {
		return 0
	}
	sorted := make([]ClientGroup, len(groups))
	copy(sorted, groups)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	h := fnv.New64()
	for _, g := range sorted {
		h.Write([]byte(g.ID))
		h.Write([]byte{0})
		// Name is display-only: a rename must not force a fleet-wide re-push.
		// Canonicalize ("10.0.0.1/24" -> "10.0.0.0/24") and dedupe so an
		// equivalent spelling cannot force a fleet-wide re-push.
		nets := make([]string, 0, len(g.Networks))
		seenNets := make(map[string]struct{}, len(g.Networks))
		for _, raw := range g.Networks {
			n := normalizeGroupNetwork(raw)
			if _, dup := seenNets[n]; dup {
				continue
			}
			seenNets[n] = struct{}{}
			nets = append(nets, n)
		}
		sort.Strings(nets)
		for _, n := range nets {
			h.Write([]byte(n))
			h.Write([]byte{0})
		}
		// Normalize exactly what matching normalizes, so "/dns-query/*" and
		// "*" (and case/prefix variants of an ID) hash alike.
		clients := append([]string(nil), g.Clients...)
		for i := range clients {
			clients[i] = normalizeGroupClient(clients[i])
		}
		sort.Strings(clients)
		prev := ""
		for i, c := range clients {
			// Matching collapses equivalent IDs ("kids", "KIDS",
			// "/dns-query/kids") into one map entry; the hash must too.
			if i > 0 && c == prev {
				continue
			}
			h.Write([]byte(c))
			h.Write([]byte{0})
			prev = c
		}
		h.Write(fmt.Appendf(nil, "%016x", RecordsHash(g.Records)))
		h.Write([]byte{0})
	}
	return h.Sum64()
}
