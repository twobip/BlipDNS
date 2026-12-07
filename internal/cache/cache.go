// Package cache provides a TTL-aware DNS response cache with request
// coalescing (singleflight) to suppress cache stampedes. The cache is
// size-bounded (LRU eviction). Entries expire at their record TTL, capped
// by the configured maximum — the cache never serves records past the TTL
// their owner published.
package cache

import (
	"container/list"
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"
)

// promoteEvery controls how often a cache hit promotes its entry to the front
// of the LRU. Promoting on every hit would force every concurrent reader to
// take the exclusive lock (list mutation is not safe under RLock); promoting
// on 1-in-N hits keeps an approximate-LRU ordering while the common hit path
// stays entirely on shared locks + atomics.
const promoteEvery = 16

// maxAllowedCacheEntries caps the cache size to prevent absurd memory use
// (each entry holds a full DNS message; 1M entries is already gigabytes).
const maxAllowedCacheEntries = 1000000

// defaultMaxEntries is used when New is called with 0 (unlimited) to prevent
// unbounded growth: an unbounded cache grows forever on a rotating scanner.
// Callers that explicitly want unlimited should still pass 0 and get the
// bounded default; true unlimited is available via SetMaxEntries(0) explicitly
// after construction (documented as dangerous).
const defaultMaxEntries = 100000

// A count-only cap is not a memory cap: each entry holds a full dns.Msg, and
// an attacker zone can return large EDNS answers. Budget the wire size too,
// assuming 4 KiB per entry unless the actual message is larger.
const (
	cacheBytesPerEntry = 4096
	maxCacheBytes      = 512 << 20
)

func cacheBytesFor(maxEntries int) int64 {
	if maxEntries <= 0 {
		return 0 // explicit unlimited
	}
	return min(int64(maxEntries)*cacheBytesPerEntry, int64(maxCacheBytes))
}

// maxInflightUpstream bounds concurrent upstream fetches (singleflight
// misses) so a cache-bypass flood cannot park thousands of goroutines/FDs on
// stalled upstreams. DoHit queues up to maxInflightWait for a slot and sheds
// with an overload error past that.
const maxInflightUpstream = 256

// maxInflightWait bounds how long a cache miss queues for an inflight slot
// before it is shed as overload. A burst of distinct names (cold CDN page, an
// hourly reverse sweep) routinely exceeds one label's slots while the upstream
// is perfectly healthy; a short wait serves those at the cost of latency
// instead of SERVFAILing them. Past the wait the old fail-fast applies, so a
// stalled upstream still sheds rather than parking the DNS path.
const maxInflightWait = 500 * time.Millisecond

// upstreamPartitions splits the inflight semaphore by upstream label so one
// blackholed upstream cannot starve every other resolver: each partition
// holds maxInflightUpstream/upstreamPartitions slots (4×64 = 256 total, same
// ceiling as the old global). The label is only hashed, never parsed.
//
// 16 partitions gave each label only 16 slots, which a typical install (one
// "auto" rotation label for the whole pool) saturates the moment an upstream
// starts timing out: at the 5s default timeout that is ~3 fetches/s, so every
// other miss sheds. Four partitions keep the isolation (a blackholed upstream
// can still only hold a quarter of the ceiling) while giving a small pool 64
// slots per label.
const upstreamPartitions = 4

// upstreamInflight bounds concurrent upstream fetches across all Cache
// instances in the process, partitioned for per-upstream fairness.
var upstreamInflight [upstreamPartitions]chan struct{}

func init() {
	for i := range upstreamInflight {
		upstreamInflight[i] = make(chan struct{}, maxInflightUpstream/upstreamPartitions)
	}
}

// inflightFor returns the semaphore partition for an upstream label.
func inflightFor(label string) chan struct{} {
	h := uint32(2166136261)
	for i := 0; i < len(label); i++ {
		h ^= uint32(label[i])
		h *= 16777619
	}
	return upstreamInflight[h%upstreamPartitions]
}

// janitorInterval is how often expired entries are swept. Expired entries are
// otherwise removed lazily on Get; without a sweep a cold cache grows forever.
const janitorInterval = time.Minute

type entry struct {
	key    Key
	msg    *dns.Msg
	size   int64 // approximate wire size, for the byte budget
	expire time.Time
	hits   atomic.Uint64
	elem   *list.Element
}

// Cache stores DNS responses keyed by (name, type, class). When maxEntries
// is exceeded the least-recently-used entry is evicted. Each entry records
// how often it has been served (hits) to drive approximate-LRU promotion.
type Cache struct {
	mu         sync.RWMutex
	items      map[Key]*entry
	lru        *list.List
	ttlCap     time.Duration
	maxEntries int
	maxBytes   int64
	bytes      int64
	group      singleflight.Group
	now        func() time.Time
	stopCh     chan struct{}
	stopOnce   sync.Once
}

// New creates a Cache. ttlCap is the maximum time a response may be cached
// regardless of its record TTL. maxEntries bounds the number of cached
// responses in memory; 0 selects a sane bounded default (defaultMaxEntries)
// instead of unlimited growth. Use SetMaxEntries(0) explicitly after
// construction only if truly unbounded growth is acceptable.
func New(ttlCap time.Duration, maxEntries int) *Cache {
	if ttlCap <= 0 {
		ttlCap = time.Hour
	}
	if maxEntries == 0 {
		maxEntries = defaultMaxEntries
	}
	if maxEntries < 0 {
		maxEntries = 0
	}
	if maxEntries > maxAllowedCacheEntries {
		maxEntries = maxAllowedCacheEntries
	}
	hint := min(maxEntries, 1024)
	c := &Cache{
		items:      make(map[Key]*entry, hint),
		lru:        list.New(),
		ttlCap:     ttlCap,
		maxEntries: maxEntries,
		maxBytes:   cacheBytesFor(maxEntries),
		now:        time.Now,
		stopCh:     make(chan struct{}),
	}
	go c.janitor()
	return c
}

// Stop terminates the janitor goroutine. Long-lived servers never need it,
// but tests creating many caches should call it to avoid goroutine leaks.
func (c *Cache) Stop() {
	if c == nil {
		return
	}
	c.stopOnce.Do(func() { close(c.stopCh) })
}

// janitor periodically purges expired entries so a cold cache does not grow
// forever on entries that are never re-queried (and thus never lazily
// expired on Get).
func (c *Cache) janitor() {
	t := time.NewTicker(janitorInterval)
	defer t.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case <-t.C:
			c.purgeExpired()
		}
	}
}

// purgeExpired removes entries past their expiry without stalling readers:
// keys are collected under the shared lock, then deleted in short exclusive
// bursts. Bounded at 1024/pass (janitor runs every minute; leftovers wait
// for the next pass).
// ponytail: single-pass full sweep; shard the map if the 60s p99 spike shows.
func (c *Cache) purgeExpired() {
	now := c.now()
	c.mu.RLock()
	var expired []Key
	for k, e := range c.items {
		if now.After(e.expire) {
			expired = append(expired, k)
			if len(expired) >= 1024 {
				break
			}
		}
	}
	c.mu.RUnlock()
	if len(expired) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, k := range expired {
		if e, ok := c.items[k]; ok && now.After(e.expire) {
			delete(c.items, k)
			c.bytes -= e.size
			if e.elem != nil {
				c.lru.Remove(e.elem)
			}
		}
	}
	if c.bytes < 0 {
		c.bytes = 0
	}
}

// Key identifies a cached response by (name, type, class) plus the upstream
// partition label and the DNSSEC DO/CD/AD bits. It is a comparable struct used
// directly as the map key: building it allocates nothing (unlike a formatted
// string) and lookups hash a few fixed words instead of re-hashing the whole
// encoded name.
type Key struct {
	Name   string // FQDN, lowercased (DNS names are case-insensitive; 0x20-mixed case must not mint extra entries)
	Label  string // upstream partition ("" = default); never parsed, only compared
	QType  uint16
	QClass uint16
	DO     bool // DNSSEC OK bit from the query OPT (DO=1 answers differ: RRSIGs)
	CD     bool // Checking-Disabled bit: CD=1 answers skip validation
	AD     bool // Authenticated-Data bit: AD=1 signals validated data
	// Gen versions the partition across runtime upstream/trust changes. It is
	// set by the DNS server (0 otherwise) so a fetch started under the old
	// policy can never be read back under the new one.
	Gen uint64
}

// KeyOf returns the cache key for the first question of m.
func KeyOf(m *dns.Msg) Key {
	if m == nil || len(m.Question) == 0 {
		return Key{}
	}
	q := m.Question[0]
	return KeyOfNormalized(q.Name, q.Qtype, q.Qclass, doBit(m), m.CheckingDisabled, m.AuthenticatedData)
}

// doBit reports the DNSSEC DO bit from the query OPT (DO=1 answers carry
// RRSIGs and must not share cache entries with DO=0).
func doBit(m *dns.Msg) bool {
	if opt := m.IsEdns0(); opt != nil && opt.Do() {
		return true
	}
	return false
}

// KeyOfNormalized returns the cache key for an already-lowercased FQDN plus
// type/class/DO/CD/AD. Use it when the caller already normalized the qname (e.g. the
// DNS serve path) to avoid a second strings.ToLower allocation per query.
// F-10: CD and AD are part of the key so responses generated under one
// validation semantic are never served to a client requesting another.
func KeyOfNormalized(fqdn string, qtype, qclass uint16, do, cd, ad bool) Key {
	// DNS names are ASCII: fast-path the common already-lowercase case.
	lower := fqdn
	for i := 0; i < len(fqdn); i++ {
		if c := fqdn[i]; c >= 'A' && c <= 'Z' {
			lower = strings.ToLower(fqdn)
			break
		}
	}
	return Key{Name: lower, QType: qtype, QClass: qclass, DO: do, CD: cd, AD: ad}
}

// String renders the key as "name|qtype|qclass|label|do|cd|ad". Not used on the cache
// read path — it exists for the singleflight coalescing key (string-keyed)
// and for logs. The label (upstream partition) is included so concurrent
// identical queries routed to different upstreams are not coalesced onto one
// fetch that would answer both partitions from a single upstream. The DO/CD/AD
// bits are included so DNSSEC and non-DNSSEC queries are not coalesced either.
func (k Key) String() string {
	// Single alloc in the common case: sized stack scratch for
	// name+label+separators+numbers (the old concat+Itoa chain built ~5
	// temporaries per cache miss). Only oversized keys heap-allocate.
	var fixed [256]byte
	b := fixed[:0]
	if need := len(k.Name) + len(k.Label) + 45; need > len(fixed) {
		b = make([]byte, 0, need)
	}
	b = append(b, k.Name...)
	b = append(b, '|')
	b = strconv.AppendUint(b, uint64(k.QType), 10)
	b = append(b, '|')
	b = strconv.AppendUint(b, uint64(k.QClass), 10)
	b = append(b, '|')
	b = append(b, k.Label...)
	b = append(b, '|', bit(k.DO), bit(k.CD), bit(k.AD))
	// Keep the zero generation's format stable (existing tests/logs); runtime
	// generations append a suffix so they never coalesce with generation 0.
	if k.Gen != 0 {
		b = append(b, '|')
		b = strconv.AppendUint(b, k.Gen, 10)
	}
	return string(b)
}

func bit(b bool) byte {
	if b {
		return '1'
	}
	return '0'
}

// MinTTL returns the smallest TTL carried by m's answer or authority section,
// with the RFC 2308 negative-cache rule (min of SOA TTL and SOA minimum)
// applied. Zero means "do not cache": no records, or a TTL of 0. Shared with
// the DoH Cache-Control path so the HTTP freshness and the cache expiry are
// one rule.
func MinTTL(m *dns.Msg) time.Duration {
	if m == nil {
		return 0
	}
	min := uint32(0)
	seen := false
	for _, rr := range m.Answer {
		if rr == nil || rr.Header() == nil {
			continue
		}
		t := rr.Header().Ttl
		// RFC 2308 §3: negative answers cache for min(SOA TTL, SOA minimum).
		// A positive answer never carries an SOA, so this only affects the
		// negative (NXDOMAIN/NODATA) path while keeping one walk.
		if soa, ok := rr.(*dns.SOA); ok && soa.Minttl < t {
			t = soa.Minttl
		}
		if !seen || t < min {
			min = t
			seen = true
		}
	}
	for _, rr := range m.Ns {
		if rr == nil || rr.Header() == nil {
			continue
		}
		t := rr.Header().Ttl
		if soa, ok := rr.(*dns.SOA); ok && soa.Minttl < t {
			t = soa.Minttl
		}
		if !seen || t < min {
			min = t
			seen = true
		}
	}
	if !seen {
		// No records at all: a bare negative without SOA must not be
		// cached (RFC 2308) — a spoofed negative would otherwise pin the
		// name. Zero is the no-cache signal (see Set).
		return 0
	}
	if min == 0 {
		// TTL-0 means "do not cache": re-serve it and the owner can pin
		// fresh answers every query.
		return 0
	}
	return time.Duration(min) * time.Second
}

// Get returns a fresh copy of a cached response with decremented TTLs, or
// (nil, false) on miss/expiry. A hit bumps the entry's popularity count and
// (every promoteEvery-th hit) marks it most-recently-used so it survives LRU
// eviction.
//
// The message fields (msg/expire) are snapshotted under the shared lock and
// copied after unlock: reading them after RUnlock would race with Set (which
// replaces them under the exclusive lock).
func (c *Cache) Get(k Key) (*dns.Msg, bool) {
	if k.Name == "" {
		return nil, false
	}
	c.mu.RLock()
	e, ok := c.items[k]
	if !ok {
		c.mu.RUnlock()
		return nil, false
	}
	// Snapshot under RLock before any unlock: e.msg/e.expire are mutated by
	// Set under the write lock, so reading them after RUnlock races.
	now := c.now()
	expire := e.expire
	msg := e.msg
	shouldPromote := e.hits.Add(1)%promoteEvery == 0
	c.mu.RUnlock()
	if now.After(expire) {
		// Expired: take the exclusive lock to delete it (or use a value a
		// concurrent Set refreshed in the meantime). Single clock read, single
		// re-lookup under the write lock.
		c.mu.Lock()
		now2 := c.now()
		if e2, ok2 := c.items[k]; ok2 {
			if !now2.After(e2.expire) {
				expire = e2.expire
				msg = e2.msg
				now = now2
				c.mu.Unlock()
				goto copySnap
			}
			delete(c.items, k)
			c.bytes -= e2.size
			if c.bytes < 0 {
				c.bytes = 0
			}
			if e2.elem != nil {
				c.lru.Remove(e2.elem)
			}
		}
		c.mu.Unlock()
		return nil, false
	}
	// Approximate LRU: promote only every promoteEvery-th hit.
	if shouldPromote {
		c.mu.Lock()
		// Re-check: the entry may have been evicted or replaced meanwhile.
		if e2, ok2 := c.items[k]; ok2 && e2 == e && e.elem != nil {
			c.lru.MoveToFront(e.elem)
		}
		c.mu.Unlock()
	}

copySnap:
	remaining := expire.Sub(now)
	ttl := uint32(remaining / time.Second)
	if ttl < 1 {
		ttl = 1
	}
	if msg == nil {
		return nil, false
	}
	out := msg.Copy()
	for _, rr := range out.Answer {
		if rr == nil || rr.Header() == nil {
			continue
		}
		rr.Header().Ttl = ttl
	}
	// Authority and additional sections expire with the entry too: serving
	// them with their original (now stale) TTLs would promise freshness the
	// cache no longer has. The OPT pseudo-RR carries no TTL (its TTL field
	// encodes extended RCODE/version/flags such as DO) and must be left
	// alone.
	for _, rr := range out.Ns {
		if rr == nil || rr.Header() == nil {
			continue
		}
		rr.Header().Ttl = ttl
	}
	for _, rr := range out.Extra {
		if _, ok := rr.(*dns.OPT); ok {
			continue
		}
		if rr == nil || rr.Header() == nil {
			continue
		}
		rr.Header().Ttl = ttl
	}
	return out, true
}

// Set stores a response for its record TTL (capped at ttlCap), evicting the
// least-recently-used entry if the cache is over its size limit. Setting an
// existing key refreshes its value and TTL but preserves its hit count.
// The message copy happens outside the exclusive lock so large responses
// don't stall concurrent readers.
func (c *Cache) Set(k Key, m *dns.Msg) {
	if k.Name == "" || m == nil {
		return
	}
	// Only NOERROR and NXDOMAIN are cacheable. A transient SERVFAIL/REFUSED
	// carries no TTL, so it must never be pinned (RFC 9520 §5: do not cache
	// SERVFAIL) — every client on that upstream view would otherwise stay
	// broken for the whole window.
	if m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
		return
	}
	now := c.now()
	ttl := MinTTL(m)
	if ttl <= 0 {
		// No-cache signal from MinTTL: bare negatives without SOA and
		// TTL-0 records are never stored.
		return
	}
	if ttl > c.ttlCap {
		ttl = c.ttlCap
	}
	cp := m.Copy()
	size := int64(m.Len())
	expire := now.Add(ttl)
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.items[k]; ok {
		c.bytes += size - e.size
		e.msg, e.size, e.expire = cp, size, expire
		c.lru.MoveToFront(e.elem)
		c.evictLocked()
		return
	}
	e := &entry{key: k, msg: cp, size: size}
	e.expire = expire
	e.elem = c.lru.PushFront(e)
	c.items[k] = e
	c.bytes += size
	c.evictLocked()
}

func (c *Cache) evictLocked() {
	for (c.maxEntries > 0 && c.lru.Len() > c.maxEntries) || (c.maxBytes > 0 && c.bytes > c.maxBytes) {
		last := c.lru.Back()
		if last == nil {
			return
		}
		e := last.Value.(*entry)
		delete(c.items, e.key)
		c.lru.Remove(last)
		c.bytes -= e.size
	}
	if c.bytes < 0 {
		c.bytes = 0
	}
}

// SetMaxEntries adjusts the in-memory size limit at runtime (0 = unlimited).
// The cache is trimmed immediately if the new limit is below the current size.
// This lets the controller tune the cache without a blipd restart.
// Absurd values (>maxAllowedCacheEntries) are capped to maxAllowedCacheEntries
// to prevent a misconfigured push from exhausting memory.
func (c *Cache) SetMaxEntries(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n < 0 {
		n = 0
	}
	if n > maxAllowedCacheEntries {
		n = maxAllowedCacheEntries
	}
	c.maxEntries = n
	c.maxBytes = cacheBytesFor(n)
	c.evictLocked()
}

// DefaultMaxEntries returns the bounded default the blipd config and
// management API substitute when 0 is passed: 0 never means unlimited on
// those paths. (SetMaxEntries(0) itself remains explicit-unlimited for
// direct cache users.)
func DefaultMaxEntries() int { return defaultMaxEntries }

// DoHit returns a cached response if present, otherwise runs fn (coalescing
// concurrent identical fetches onto one upstream call). The bool reports
// whether the answer came from cache without waiting: requests coalesced
// behind an in-flight fetch report false — they waited out the full upstream
// latency, so counting them as hits would bill upstream time to the cache
// averages on the dashboard.
//
// The request context is propagated: if ctx is cancelled while coalesced
// behind an in-flight fetch, DoHit returns ctx.Err() instead of blocking on
// the upstream. A global inflight semaphore bounds concurrent upstream
// fetches (held by the singleflight leader only, so a burst of identical
// queries coalesces onto one slot); when saturated DoHit waits up to
// maxInflightWait for a slot, then sheds with an overload error instead of
// parking the DNS path.
func (c *Cache) DoHit(ctx context.Context, k Key, fn func() (*dns.Msg, error)) (*dns.Msg, bool, error) {
	if m, ok := c.Get(k); ok {
		return m, true, nil
	}
	// singleflight is string-keyed; the String() build runs on the miss path
	// only, never on a cache hit. DoChan lets a cancelled caller stop waiting
	// without cancelling the shared fetch for other waiters. The inflight
	// semaphore is acquired inside the singleflight func so only the leader
	// holds a slot — coalesced waiters share it.
	ch := c.group.DoChan(k.String(), func() (interface{}, error) {
		sem := inflightFor(k.Label)
		select {
		case sem <- struct{}{}:
			// Slot free: the common path, nothing allocated.
		default:
			// Contended: queue briefly instead of shedding at once, so a
			// burst of distinct names (cold CDN page) is served rather than
			// SERVFAILed while the upstream is healthy. Bounded by
			// maxInflightWait and by the caller's context, so a stalled
			// upstream still sheds. The timer is built only on this path so
			// the common acquire stays alloc-free.
			t := time.NewTimer(maxInflightWait)
			defer t.Stop()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-t.C:
				return nil, fmt.Errorf("upstream overloaded: too many concurrent fetches")
			}
		}
		defer func() { <-sem }()
		m, ferr := fn()
		if ferr != nil {
			return nil, ferr
		}
		c.Set(k, m)
		return m, nil
	})
	select {
	case <-ctx.Done():
		return nil, false, ctx.Err()
	case r := <-ch:
		if r.Err != nil {
			return nil, false, r.Err
		}
		m, ok := r.Val.(*dns.Msg)
		if !ok || m == nil {
			return nil, false, fmt.Errorf("upstream returned nil response")
		}
		if r.Shared {
			// Coalesced callers share one result pointer; serve() mutates the
			// returned message (Id, Question), so give each sharer its own copy
			// instead of racing on a shared one. The cache stored its own copy
			// in Set, so this does not touch cached state.
			m = m.Copy()
		}
		// ponytail: coalesced waiters report a miss (they waited out the fetch);
		// per-waiter latency truthfulness wins over counting deduplicated trips.
		return m, false, nil
	}
}

// Purge drops every cached response. It is used when the blocklist changes so
// answers cached while a domain was allowed are not served after it is (re)
// blocked, and vice versa.
func (c *Cache) Purge() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items = make(map[Key]*entry, len(c.items))
	c.lru.Init()
	c.bytes = 0
}

// Delete drops a single cached entry, e.g. a response discovered (via CNAME
// inspection) to point at a newly-blocked domain after it was cached.
func (c *Cache) Delete(k Key) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.items[k]; ok {
		delete(c.items, k)
		c.bytes -= e.size
		if c.bytes < 0 {
			c.bytes = 0
		}
		if e.elem != nil {
			c.lru.Remove(e.elem)
		}
	}
}

// Len returns the number of cached entries.
func (c *Cache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.items)
}
