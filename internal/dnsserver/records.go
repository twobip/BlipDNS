package dnsserver

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/miekg/dns"
	"github.com/twobip/BlipDNS/internal/control"
	"github.com/twobip/BlipDNS/internal/filter"
)

// defaultRecordTTL is the TTL used when a record entry omits one (0). A
// negative TTL is rejected by SetRecords; Lookup still falls back to the
// default defensively for any out-of-range value that reaches it.
const defaultRecordTTL = 60

// maxRecordTTL is control.MaxRecordTTL: the wire type's TTL cap lives with the
// wire type so blipc can enforce it at input.
const maxRecordTTL = control.MaxRecordTTL

// maxLocalRecords caps the number of static records accepted in one push so a
// misconfigured controller cannot exhaust blipd memory.
const maxLocalRecords = 10000

// recordCacheVersion is the on-disk snapshot format for
// records_cache_file. Version 1 was a bare JSON array of records (no client
// groups); it is still read so an upgrade keeps serving names before the
// controller re-pushes.
const recordCacheVersion = 2

// RecordStore holds static DNS records (A, AAAA, CNAME) answered locally by
// blipd instead of being forwarded upstream. PTR queries for an IP present in
// the records are synthesized locally from the matching A/AAAA entry, so LAN
// reverse lookups never need to leave the box. It implements
// control.RecordController and control.ClientGroupController.
//
// Records whose domain begins with "*." are treated as wildcards: e.g.
// "*.lan.twobip.com" answers any subdomain of lan.twobip.com (host.lan.twobip.com,
// deep.host.lan.twobip.com, …) but NOT lan.twobip.com itself. This mirrors the
// suffix/wildcard matching used by the filter policy store. An exact (non-wildcard)
// record always takes precedence over a wildcard.
//
// The store has two layers: the fleet-wide records and per-client-group
// records. A group is a named set of source CIDRs (plus optional DoH client
// IDs used as an equal-specificity tie-break, exactly like filter.Policy). A
// client that matches a group looks the queried name up in that group's set
// first; a name the group does not define falls through to the fleet-wide set.
// So a group can shadow a global name for its clients (the split-horizon
// case) without hiding every other local name from them.
type RecordStore struct {
	mu        sync.RWMutex
	global    recordSet
	groups    []compiledGroup
	groupsSum uint64 // cached ClientGroupsHash: recomputed on install, not per stats poll
	cachePath string
	// persistMu serializes cache writes so two concurrent Set* calls cannot
	// interleave snapshots and persist a stale half.
	persistMu sync.Mutex
}

// recordSet is one layer of records with its hot-path parsing done once at
// build: resolved RR type, pre-parsed IP and pre-computed TTL/target.
type recordSet struct {
	records   map[string][]compiledRecord // exact: keyed by lowercased domain (no trailing .)
	wildcards map[string][]compiledRecord // wildcard: keyed by the parent suffix (e.g. "lan.twobip.com" for "*.lan.twobip.com")
	// raw preserves the original entries for GetRecords/Hash round-trips.
	raw []control.RecordEntry
	// ptrIndex maps string(ip) -> indexes into raw for O(1) PTR synthesis.
	ptrIndex map[string][]int
}

func newRecordSet() recordSet {
	return recordSet{
		records:   make(map[string][]compiledRecord),
		wildcards: make(map[string][]compiledRecord),
		ptrIndex:  make(map[string][]int),
	}
}

// compiledGroup is a control.ClientGroup with its networks parsed and its
// records compiled once at push time.
type compiledGroup struct {
	group          control.ClientGroup // raw, for readback/hash
	nets           []*net.IPNet
	excludeNets    []*net.IPNet        // "!CIDR": subtract these sources from the group
	anyNetwork     bool                // Networks contained "*": match any source IP
	clients        map[string]struct{} // folded DoH client IDs
	excludeClients map[string]struct{} // "!id": subtract these DoH clients from the group
	anyClient      bool                // Clients contained "*": match any DoH client
	set            recordSet
}

// compiledRecord is a RecordEntry with its hot-path parsing done once at
// SetRecords: resolved RR type, pre-parsed IP and pre-computed TTL/target.
type compiledRecord struct {
	entry  control.RecordEntry
	rrType uint16
	ip     net.IP
	target string // FQDN for CNAME / PTR owner
	ttl    uint32
}

func compileRecord(r control.RecordEntry) (compiledRecord, bool) {
	rrType, ok := dns.StringToType[strings.ToUpper(strings.TrimSpace(r.Type))]
	if !ok {
		return compiledRecord{}, false
	}
	if rrType != dns.TypeA && rrType != dns.TypeAAAA && rrType != dns.TypeCNAME {
		return compiledRecord{}, false
	}
	// Compare TTL as int before any uint32 cast: casting first would truncate
	// large values (e.g. 1<<32+5 -> 5) and dodge the cap, and a negative
	// would wrap to ~136 years.
	var ttl uint32
	if r.TTL <= 0 {
		ttl = defaultRecordTTL
	} else if r.TTL > maxRecordTTL {
		ttl = maxRecordTTL
	} else {
		ttl = uint32(r.TTL)
	}
	cr := compiledRecord{entry: r, rrType: rrType, ttl: ttl}
	switch rrType {
	case dns.TypeA:
		ip := net.ParseIP(strings.TrimSpace(r.Value))
		if ip == nil || ip.To4() == nil {
			return compiledRecord{}, false
		}
		cr.ip = ip
	case dns.TypeAAAA:
		ip := net.ParseIP(strings.TrimSpace(r.Value))
		if ip == nil || ip.To16() == nil || ip.To4() != nil {
			return compiledRecord{}, false
		}
		cr.ip = ip
	case dns.TypeCNAME:
		cr.target = dns.Fqdn(r.Value)
	}
	return cr, true
}

func NewRecordStore() *RecordStore {
	return &RecordStore{global: newRecordSet()}
}

// SetCachePath points the store at the file the applied record set is
// persisted to and loads any snapshot already there, returning how many
// records it held (global plus group records). A missing file is not an error
// (first start after the upgrade, or a node that never received records): 0,
// nil.
func (rs *RecordStore) SetCachePath(path string) (int, error) {
	rs.mu.Lock()
	rs.cachePath = path
	rs.mu.Unlock()
	if path == "" {
		return 0, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		// Version 1: a bare record array. Groups did not exist yet, so an
		// upgrade keeps serving local names until the controller re-pushes.
		var recs []control.RecordEntry
		if err := json.Unmarshal(data, &recs); err != nil {
			return 0, fmt.Errorf("records cache %s: %w", path, err)
		}
		// Through SetRecords so a corrupted or hand-edited cache is validated
		// (and rejected wholesale) instead of served.
		if err := rs.SetRecords(recs); err != nil {
			return 0, fmt.Errorf("records cache %s: %w", path, err)
		}
		return len(recs), nil
	}
	var snap recordCacheSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return 0, fmt.Errorf("records cache %s: %w", path, err)
	}
	if err := rs.applySnapshot(snap); err != nil {
		return 0, fmt.Errorf("records cache %s: %w", path, err)
	}
	return snap.recordCount(), nil
}

// recordCacheSnapshot is the versioned records_cache_file payload.
type recordCacheSnapshot struct {
	Version int                   `json:"version"`
	Records []control.RecordEntry `json:"records"`
	Groups  []control.ClientGroup `json:"groups,omitempty"`
}

func (s recordCacheSnapshot) recordCount() int {
	n := len(s.Records)
	for _, g := range s.Groups {
		n += len(g.Records)
	}
	return n
}

// applySnapshot installs a persisted global set plus client groups atomically
// (a corrupt group must not leave a half-applied view).
func (rs *RecordStore) applySnapshot(snap recordCacheSnapshot) error {
	// Fail closed on a newer format instead of silently dropping fields a
	// future version may add. Version 0 is accepted as a hand-written v2
	// object without the field; v1 is always the bare array path above.
	if snap.Version > recordCacheVersion {
		return fmt.Errorf("unsupported cache version %d (want <= %d)", snap.Version, recordCacheVersion)
	}
	global := newRecordSet()
	if err := global.build(snap.Records); err != nil {
		return err
	}
	groups, err := compileGroups(snap.Groups)
	if err != nil {
		return err
	}
	sum := control.ClientGroupsHash(snap.Groups)
	rs.mu.Lock()
	rs.global = global
	rs.groups = groups
	rs.groupsSum = sum
	rs.mu.Unlock()
	return nil
}

// writeRecordCache persists a record set atomically: CreateTemp in the same
// directory (an unpredictable name, so a local attacker cannot pre-create a
// symlink for a privileged writer to follow) then rename, 0600 (the set
// discloses LAN topology). Mirrors blocklist.SaveCache.
func writeRecordCache(path string, records []control.RecordEntry, groups []control.ClientGroup) error {
	var data []byte
	var err error
	if len(groups) == 0 {
		// Nothing here needs v2: keep the file readable by a pre-groups
		// blipd so a rollback still serves the fleet-wide names (a v2 object
		// fails its bare-array decoder and starts with no local records).
		data, err = json.Marshal(records)
	} else {
		data, err = json.Marshal(recordCacheSnapshot{
			Version: recordCacheVersion,
			Records: records,
			Groups:  groups,
		})
	}
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".records-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// persist writes the current global set plus groups to the cache path, if
// configured. Best effort: a failed cache write must not fail a push that
// already landed in memory (the next start just misses local names until the
// controller reconciles).
func (rs *RecordStore) persist() {
	rs.persistMu.Lock()
	defer rs.persistMu.Unlock()
	rs.mu.RLock()
	path := rs.cachePath
	if path == "" {
		rs.mu.RUnlock()
		return
	}
	records := append([]control.RecordEntry(nil), rs.global.raw...)
	groups := cloneGroups(rs.groups)
	rs.mu.RUnlock()
	if err := writeRecordCache(path, records, groups); err != nil {
		log.Printf("blipd: records cache: %v", err)
	}
}

// cloneGroups returns the raw control.ClientGroup values from compiled groups
// as a deep copy (readback/hash/persist).
func cloneGroups(groups []compiledGroup) []control.ClientGroup {
	if groups == nil {
		return nil
	}
	out := make([]control.ClientGroup, len(groups))
	for i := range groups {
		out[i] = groups[i].group
		out[i].Networks = append([]string(nil), groups[i].group.Networks...)
		out[i].Clients = append([]string(nil), groups[i].group.Clients...)
		out[i].Records = append([]control.RecordEntry(nil), groups[i].group.Records...)
	}
	return out
}

// SetRecords replaces all fleet-wide local records atomically, leaving client
// groups untouched. Records whose Domain begins with "*." (e.g.
// "*.lan.twobip.com") are stored as wildcards and answered for any matching
// subdomain; the apex itself is not matched by a wildcard.
//
// Every record is validated: domain labels are ≤63 octets, total ≤253,
// charset [a-z0-9-] (input is already lowercased, punycode included); Type is
// one of A/AAAA/CNAME (case-insensitive); A values must parse with To4!=nil,
// AAAA values must parse with To16!=nil and To4==nil (no v4-mapped), CNAME
// targets must be valid hostnames; TTL is 0 (server default) or 1..maxRecordTTL
// compared as int before any uint32 cast; at most 10000 records and every
// Value ≤253 octets.
func (rs *RecordStore) SetRecords(records []control.RecordEntry) error {
	set := newRecordSet()
	if err := set.build(records); err != nil {
		return err
	}
	rs.mu.Lock()
	rs.global = set
	rs.mu.Unlock()
	rs.persist()
	return nil
}

// build compiles and validates records into the (empty) set. The caller owns
// the set until it is installed under the store lock.
func (set *recordSet) build(records []control.RecordEntry) error {
	if len(records) > maxLocalRecords {
		return fmt.Errorf("too many records: %d > %d", len(records), maxLocalRecords)
	}
	for i, r := range records {
		if err := validateRecordEntry(r); err != nil {
			return fmt.Errorf("record %d: %w", i, err)
		}
		key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Domain), "."))
		key = strings.TrimLeft(key, ".")
		if key == "" {
			continue
		}
		cr, ok := compileRecord(r)
		if !ok {
			// Validated above, so this is unreachable; keep the entry for
			// GetRecords round-trip fidelity and skip it on the lookup path.
			set.raw = append(set.raw, r)
			continue
		}
		// Precompute PTR owner target once. Leading-dot domains are
		// normalized to their bare form (".example.com" == "example.com").
		cleanDomain := strings.TrimLeft(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Domain), ".")), ".")
		cr.target = dns.Fqdn(cleanDomain)
		// CNAME target is the rdata, not the owner.
		if cr.rrType == dns.TypeCNAME {
			cr.target = dns.Fqdn(strings.TrimSpace(r.Value))
		}
		set.raw = append(set.raw, r)
		idx := len(set.raw) - 1
		if strings.HasPrefix(key, "*.") {
			parent := key[2:]
			if parent == "" {
				continue
			}
			set.wildcards[parent] = append(set.wildcards[parent], cr)
			continue
		}
		set.records[key] = append(set.records[key], cr)
		if cr.rrType == dns.TypeA || cr.rrType == dns.TypeAAAA {
			set.ptrIndex[string(cr.ip.To16())] = append(set.ptrIndex[string(cr.ip.To16())], idx)
		}
	}
	return nil
}

// SetClientGroups replaces the client groups (and their records) atomically,
// leaving the fleet-wide records untouched. An empty slice clears all groups.
// The whole push is validated first: one bad group must never leave the
// instance half-configured.
func (rs *RecordStore) SetClientGroups(groups []control.ClientGroup) error {
	// Own the slices: compiled groups are read on the query path long after
	// this call returns, so a caller mutating its input must not change a
	// live view (SetRecords is value-only and immune).
	groups = control.CloneClientGroups(groups)
	compiled, err := compileGroups(groups)
	if err != nil {
		return err
	}
	sum := control.ClientGroupsHash(groups)
	rs.mu.Lock()
	rs.groups = compiled
	rs.groupsSum = sum
	rs.mu.Unlock()
	rs.persist()
	return nil
}

// compileGroups validates a group push and compiles every group's networks
// and records once. Order is preserved for readback; matching scans (groups
// are few) and tie-breaks by ID so no rebuild is needed.
func compileGroups(groups []control.ClientGroup) ([]compiledGroup, error) {
	if len(groups) == 0 {
		return nil, nil
	}
	if err := control.ValidateClientGroups(groups); err != nil {
		return nil, err
	}
	out := make([]compiledGroup, 0, len(groups))
	for _, g := range groups {
		cg := compiledGroup{
			group:          g,
			clients:        make(map[string]struct{}, len(g.Clients)),
			excludeClients: make(map[string]struct{}, len(g.Clients)),
			set:            newRecordSet(),
		}
		for _, raw := range g.Networks {
			n := strings.TrimSpace(raw)
			exclude := strings.HasPrefix(n, "!")
			if exclude {
				n = strings.TrimSpace(n[1:])
			}
			if n == "*" {
				if !exclude {
					cg.anyNetwork = true
				}
				continue
			}
			_, ipnet, err := net.ParseCIDR(n)
			if err != nil {
				// Validated above; defensive.
				return nil, fmt.Errorf("group %q: invalid network %q: %w", g.ID, raw, err)
			}
			if exclude {
				cg.excludeNets = append(cg.excludeNets, ipnet)
			} else {
				cg.nets = append(cg.nets, ipnet)
			}
		}
		for _, raw := range g.Clients {
			c := strings.TrimSpace(raw)
			exclude := strings.HasPrefix(c, "!")
			if exclude {
				c = strings.TrimSpace(c[1:])
			}
			// Fold first: "/dns-query/*" is the documented prefix form of
			// "*", not a literal client ID.
			c = filter.FoldClientID(c)
			if c == "*" {
				if !exclude {
					cg.anyClient = true
				}
				continue
			}
			if c == "" {
				continue
			}
			if exclude {
				cg.excludeClients[c] = struct{}{}
			} else {
				cg.clients[c] = struct{}{}
			}
		}
		if err := cg.set.build(g.Records); err != nil {
			return nil, fmt.Errorf("group %q: %w", g.ID, err)
		}
		out = append(out, cg)
	}
	return out, nil
}

// matchOnes returns the longest prefix length among the group's networks that
// contains ip, or -1 when none does.
func (g *compiledGroup) matchOnes(ip net.IP) int {
	// A "*" network is the /0 baseline: every specific CIDR beats it.
	best := -1
	if g.anyNetwork {
		best = 0
	}
	for _, n := range g.nets {
		if n.Contains(ip) {
			if ones, _ := n.Mask.Size(); ones > best {
				best = ones
			}
		}
	}
	return best
}

// excluded reports whether this source address or (already folded) DoH client
// is subtracted from the group. Exclusions only ever remove a match for this
// group; another group can still select the client.
func (g *compiledGroup) excluded(ip net.IP, id string) bool {
	for _, n := range g.excludeNets {
		if n.Contains(ip) {
			return true
		}
	}
	if id != "" {
		if _, ok := g.excludeClients[id]; ok {
			return true
		}
	}
	return false
}

// matchesClient reports whether the group lists this (already folded) DoH
// client ID. "*" is handled by groupFor, which makes an anyClient group
// DoH-only.
func (g *compiledGroup) matchesClient(id string) bool {
	_, ok := g.clients[id]
	return ok && id != ""
}

// groupFor selects the group whose view applies to a client: the longest CIDR
// prefix wins; among groups matching at that same specificity a listed DoH
// client ID wins, and the lowest group ID breaks any remaining tie so the
// choice is deterministic. A client ID never outranks a more specific CIDR.
func (rs *RecordStore) groupFor(ip net.IP, clientID string, doh bool) *compiledGroup {
	if len(rs.groups) == 0 || ip == nil {
		return nil
	}
	folded := filter.FoldClientID(clientID)
	best := -1
	var idPick, anyPick, clientPick *compiledGroup
	// One pass: matchOnes is the only allocation-free CIDR scan, so compute
	// it once per group and reset the picks when a longer prefix appears.
	for i := range rs.groups {
		g := &rs.groups[i]
		// Clients ["*"] is DoH-only by definition: the group exists to give
		// every DoH client a view, so it must not also capture the same
		// source's classic-DNS queries (an all-plain group would then be
		// impossible to express).
		if g.anyClient && !doh {
			continue
		}
		ones := g.matchOnes(ip)
		if ones < 0 {
			continue
		}
		if g.excluded(ip, folded) {
			continue
		}
		if ones > best {
			best = ones
			idPick, anyPick, clientPick = nil, nil, nil
		}
		if ones != best {
			continue
		}
		if idPick == nil || g.group.ID < idPick.group.ID {
			idPick = g
		}
		if folded != "" && g.matchesClient(folded) {
			if clientPick == nil || g.group.ID < clientPick.group.ID {
				clientPick = g
			}
		}
		if doh && g.anyClient {
			if anyPick == nil || g.group.ID < anyPick.group.ID {
				anyPick = g
			}
		}
	}
	// Precedence at equal prefix: a specific client ID beats "*" (all DoH),
	// which beats a plain network match (lowest ID breaks the remaining tie).
	if clientPick != nil {
		return clientPick
	}
	if anyPick != nil {
		return anyPick
	}
	return idPick
}

// GetRecords returns the fleet-wide records as a flat slice (exact and
// wildcard). Group records are read back via GetClientGroups.
func (rs *RecordStore) GetRecords() ([]control.RecordEntry, error) {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	out := make([]control.RecordEntry, len(rs.global.raw))
	copy(out, rs.global.raw)
	return out, nil
}

// GetClientGroups returns the current client groups, including their records.
func (rs *RecordStore) GetClientGroups() ([]control.ClientGroup, error) {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	return cloneGroups(rs.groups), nil
}

// Lookup answers a query from the fleet-wide local records only. It is
// LookupFor with no client identity, used by tests and by callers that do not
// have a source IP.
func (rs *RecordStore) Lookup(req *dns.Msg) (*dns.Msg, bool) {
	return rs.LookupFor(req, nil, "", false)
}

// LookupFor answers a query from the local record store for a given client.
// Returns the response message (with the question set) and true if a local
// record matched, or false otherwise. The matching client group's records are
// checked first (group records shadow fleet-wide ones); a name the group does
// not define falls through to the fleet-wide set. A, AAAA and CNAME queries
// are answered locally; PTR queries are synthesized from the A/AAAA entries
// (see lookupPTR). doh marks a request that arrived over DoH: a group with
// Clients ["*"] selects every DoH client but no plain-DNS client.
func (rs *RecordStore) LookupFor(req *dns.Msg, clientIP net.IP, clientID string, doh bool) (*dns.Msg, bool) {
	if req == nil || len(req.Question) == 0 {
		return nil, false
	}
	if rs == nil {
		return nil, false
	}
	q := req.Question[0]
	// ASCII fast-path normalize (DNS is ASCII): avoid ToLower alloc when
	// already lowercase. Leading-dot queries (".example.com") are treated as
	// their bare form for equivalence.
	domain := strings.TrimSuffix(q.Name, ".")
	domain = strings.TrimLeft(domain, ".")
	needLower := false
	for i := 0; i < len(domain); i++ {
		if c := domain[i]; c >= 'A' && c <= 'Z' {
			needLower = true
			break
		}
	}
	if needLower {
		domain = strings.ToLower(domain)
	}
	if domain == "" {
		return nil, false
	}

	// Hold the read lock across selection and answer construction: the sets
	// are immutable once built, but SetRecords/SetClientGroups replace the
	// store's fields, so a pointer read outside the lock would race the swap.
	// The critical section is map reads only (µs); pushes are rare.
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	group := rs.groupFor(clientIP, clientID, doh)

	if q.Qtype == dns.TypePTR {
		if group != nil {
			if resp, ok := lookupPTR(&group.set, req, q.Name); ok {
				return resp, true
			}
		}
		return lookupPTR(&rs.global, req, q.Name)
	}

	// An exact record always wins; otherwise fall back to the most specific
	// (deepest) wildcard covering the queried subdomain. A wildcard "*.root"
	// matches host.root and deep.host.root but not "root" itself (no apex match),
	// matching the suffix/wildcard semantics used by the filter policy store.
	// Dot-walk without Split/Join allocations.
	if group != nil {
		if resp, ok := lookupIn(&group.set, req, domain); ok {
			return resp, true
		}
	}
	return lookupIn(&rs.global, req, domain)
}

// lookupIn answers req from one record set. The second result is false when
// the set has no record for the name at all (so the caller may fall through to
// the next layer); a known name with no record of the queried type returns an
// authoritative NODATA response with ok=true. The caller holds rs.mu.
func lookupIn(set *recordSet, req *dns.Msg, domain string) (*dns.Msg, bool) {
	recs := set.records[domain]
	exact := len(recs) > 0
	if !exact {
		for i := 0; i < len(domain); i++ {
			if domain[i] != '.' {
				continue
			}
			if w, ok := set.wildcards[domain[i+1:]]; ok {
				recs = w
				break
			}
		}
	}
	if len(recs) == 0 {
		return nil, false
	}
	q := req.Question[0]

	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	resp.RecursionAvailable = true // blipd recurses via upstream; nslookup warns without this

	var matched, nameKnown bool
	for _, r := range recs {
		rrType := r.rrType
		// Only an exact match proves the name exists: a wildcard (*.lan)
		// covering the suffix must not answer authoritative NODATA for
		// types it does not carry (it would void TXT/MX/SPF under the
		// suffix). A wildcard type-miss falls through to upstream instead.
		if exact {
			nameKnown = true
		}
		if rrType != q.Qtype {
			continue
		}
		switch rrType {
		case dns.TypeA:
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: r.ttl},
				A:   r.ip.To4(),
			})
		case dns.TypeAAAA:
			resp.Answer = append(resp.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: r.ttl},
				AAAA: r.ip.To16(),
			})
		case dns.TypeCNAME:
			resp.Answer = append(resp.Answer, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: r.ttl},
				Target: dns.Fqdn(r.entry.Value),
			})
		default:
			continue
		}
		matched = true
	}

	if matched {
		return resp, true
	}
	if nameKnown {
		// The name exists locally but has no record of the queried type:
		// NODATA (NOERROR, no answers), not a fallthrough to upstream
		// NXDOMAIN. resp is already an authoritative empty reply.
		return resp, true
	}
	return nil, false
}

// lookupPTR synthesizes a PTR answer from the A/AAAA records already held: a
// reverse query for an IP present in a record set returns the record name(s).
// Unknown IPs and non-arpa names fall through (nil, false) so the caller
// decides — serve() NXDOMAINs non-public reverse locally and forwards the
// rest. Only exact records participate; a wildcard (*.lan) has no single name
// to return, so it is skipped. The caller holds rs.mu.
func lookupPTR(set *recordSet, req *dns.Msg, qname string) (*dns.Msg, bool) {
	if set == nil || req == nil {
		return nil, false
	}
	ip, ok := ptrIPFromArpa(qname)
	if !ok {
		return nil, false
	}
	indexes := set.ptrIndex[string(ip.To16())]
	if len(indexes) == 0 {
		return nil, false
	}
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	resp.RecursionAvailable = true
	for _, idx := range indexes {
		if idx < 0 || idx >= len(set.raw) {
			continue
		}
		r := set.raw[idx]
		// Compare TTL as int before any uint32 cast (defensive: SetRecords
		// already validates 0..maxRecordTTL).
		ttl := uint32(defaultRecordTTL)
		if r.TTL > 0 {
			if r.TTL > maxRecordTTL {
				ttl = maxRecordTTL
			} else {
				ttl = uint32(r.TTL)
			}
		}
		resp.Answer = append(resp.Answer, &dns.PTR{
			Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: ttl},
			Ptr: dns.Fqdn(strings.TrimLeft(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Domain), ".")), ".")),
		})
	}
	if len(resp.Answer) == 0 {
		return nil, false
	}
	return resp, true
}

// ptrIPFromArpa parses a reverse-DNS name ("4.30.168.192.in-addr.arpa.") into
// the IP it denotes. Both v4 (in-addr.arpa) and v6 (ip6.arpa, 32 nibbles) are
// handled; anything else returns false.
func ptrIPFromArpa(name string) (net.IP, bool) {
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	if rest, ok := strings.CutSuffix(n, ".in-addr.arpa"); ok {
		parts := strings.Split(rest, ".")
		if len(parts) != 4 {
			return nil, false
		}
		for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
			parts[i], parts[j] = parts[j], parts[i]
		}
		if ip := net.ParseIP(strings.Join(parts, ".")); ip != nil && ip.To4() != nil {
			return ip, true
		}
		return nil, false
	}
	if rest, ok := strings.CutSuffix(n, ".ip6.arpa"); ok {
		nibbles := strings.Split(rest, ".")
		if len(nibbles) != 32 {
			return nil, false
		}
		for i, j := 0, len(nibbles)-1; i < j; i, j = i+1, j-1 {
			nibbles[i], nibbles[j] = nibbles[j], nibbles[i]
		}
		var groups [8]string
		for i := range groups {
			groups[i] = strings.Join(nibbles[i*4:(i+1)*4], "")
		}
		if ip := net.ParseIP(strings.Join(groups[:], ":")); ip != nil {
			return ip, true
		}
	}
	return nil, false
}

// Hash returns a stable checksum of the current fleet-wide records for
// reconciliation.
func (rs *RecordStore) Hash() uint64 {
	rs.mu.RLock()
	raw := rs.global.raw
	rs.mu.RUnlock()
	return control.RecordsHash(raw)
}

// GroupsHash returns a stable checksum of the current client groups for
// reconciliation (separate from Hash so an older blipd's RecordsHash stays
// comparable).
func (rs *RecordStore) GroupsHash() uint64 {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	// Cached at install/load: hashing every group and record on each stats
	// poll was pure CPU on an immutable set.
	return rs.groupsSum
}

// GroupIDFor returns the ID of the client's effective client group (the same
// longest-prefix/DoH-ID tie-break used for split-horizon records), or "" when
// the client matches no group.
func (rs *RecordStore) GroupIDFor(ip net.IP, clientID string, doh bool) string {
	if rs == nil {
		return ""
	}
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	if g := rs.groupFor(ip, clientID, doh); g != nil {
		return g.group.ID
	}
	return ""
}

// validateRecordEntry is control.ValidateRecordEntry: the wire type's
// validity rule lives with the wire type so blipc can reject bad records at
// input instead of pushing a batch blipd refuses as a whole.
func validateRecordEntry(r control.RecordEntry) error {
	return control.ValidateRecordEntry(r)
}
