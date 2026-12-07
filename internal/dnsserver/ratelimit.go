package dnsserver

import (
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/twobip/BlipDNS/internal/control"
)

// tokenBucket is a simple per-client token bucket (leaky refill). It is NOT a
// general-purpose limiter — it exists so blipd can shed abusive clients at the
// DNS layer, configurable live by the controller.
type tokenBucket struct {
	tokens float64
	last   time.Time
	// refused counts queries this client had refused (dashboard breakdown).
	// Lives with the bucket: reset when the limit is re-applied, dropped
	// with the bucket on eviction.
	refused uint64
}

// rlShards splits the bucket map so concurrent queries from different clients
// don't serialize on one mutex. 16 shards is plenty: beyond that the per-
// query FNV hash costs more than the contention it removes.
// ponytail: fixed shard count; grow only if profiles show shard collisions.
const rlShards = 16

// maxLiveClients caps tracked clients per limiter to avoid memory exhaustion
// against spoofed/rotating source IPs.
const maxLiveClients = 1 << 14

// rlIdleEvict is how idle a bucket must be before it becomes an eviction
// victim when the table is saturated. Fail-closed under an active spoof flood
// (fresh buckets keep the table full), but once the flood stops the oldest
// entries age out and legitimate new clients are admitted again — without
// this a transient flood would deny new clients forever until the next
// SetRateLimit push reset the table.
const rlIdleEvict = 60 * time.Second

type rlShard struct {
	mu      sync.Mutex
	buckets map[rlKey]*tokenBucket
}

// rlKey is a comparable, allocation-free bucket key: the masked client
// address bytes plus their length (4 = IPv4, 16 = IPv6 masked to /64, 0 =
// none). Building a string key cost one allocation per query whenever the
// limiter was enabled, which is the stock default.
type rlKey struct {
	b [16]byte
	n uint8
}

func (k rlKey) String() string {
	if k.n == 0 {
		return ""
	}
	return net.IP(k.b[:k.n]).String()
}

// rateLimiter enforces a per-client QPS limit. A qps of 0 disables limiting.
// Clients are keyed by their source IP (post trusted-proxy resolution), never
// by the self-asserted DoH client-id: an attacker could rotate the id to mint
// fresh buckets. When the table saturates, idle buckets (no query for
// rlIdleEvict) are evicted to admit new clients; when every bucket is fresh
// the limiter fails closed (denies) rather than evict-then-admit, so an
// attacker rotating source IPs gets no free pass. set() resets all buckets.
type rateLimiter struct {
	qpsVal   atomic.Int64 // 0 = disabled
	burstVal atomic.Int64
	shards   [rlShards]rlShard

	// off mirrors qps == 0 as an atomic so the (default) unlimited case
	// never takes a lock on the per-query hot path.
	off atomic.Bool
}

func newRateLimiter() *rateLimiter {
	rl := &rateLimiter{}
	for i := range rl.shards {
		rl.shards[i].buckets = make(map[rlKey]*tokenBucket)
	}
	return rl
}

// set updates the limit. A non-positive burst defaults to qps (min 1) so a
// single query is never denied. Existing buckets are reset so the new rate
// takes effect immediately. Fresh maps are allocated before locking so the
// fleet-push path never stalls queries across 16 sequential allocations.
func (rl *rateLimiter) set(qps int, burst int) {
	if qps < 0 {
		qps = 0
	}
	if burst <= 0 {
		burst = qps
		if burst < 1 {
			burst = 1
		}
	}
	fresh := make([]map[rlKey]*tokenBucket, rlShards)
	for i := range fresh {
		fresh[i] = make(map[rlKey]*tokenBucket)
	}
	for i := range rl.shards {
		sh := &rl.shards[i]
		sh.mu.Lock()
		sh.buckets = fresh[i]
		sh.mu.Unlock()
	}
	rl.qpsVal.Store(int64(qps))
	rl.burstVal.Store(int64(burst))
	rl.off.Store(qps == 0)
}

// qps returns the current per-client QPS limit (0 = disabled).
func (rl *rateLimiter) qps() int {
	return int(rl.qpsVal.Load())
}

func rlShardFor(k rlKey) int {
	// Inline zero-alloc FNV-1a over the key bytes.
	h := uint32(2166136261)
	for i := 0; i < int(k.n); i++ {
		h ^= uint32(k.b[i])
		h *= 16777619
	}
	return int(h & (rlShards - 1))
}

// allow reports whether a query from client may proceed, refilling its bucket.
func (rl *rateLimiter) allow(k rlKey) bool {
	if k.n == 0 || rl.off.Load() {
		return true // disabled (atomic fast path: no lock when unlimited)
	}
	qps := float64(rl.qpsVal.Load())
	burst := int(rl.burstVal.Load())
	if qps <= 0 {
		return true // set() flipped it between the load and here
	}
	sh := &rl.shards[rlShardFor(k)]
	sh.mu.Lock()
	now := time.Now()
	b, ok := sh.buckets[k]
	if !ok {
		// Bound tracked clients. When saturated, evict the oldest entry if
		// it has been idle long enough; otherwise fail closed (deny) rather
		// than evict-then-admit: an attacker rotating source IPs must not get
		// a free pass once the table is full, but a transient flood must not
		// deny legitimate new clients forever either.
		if len(sh.buckets) >= maxLiveClients/rlShards {
			// Saturated: evict the oldest entry if idle, else fail closed.
			// Probe at most maxEvictProbes entries — a full-table scan per
			// new IP is O(1024) under the shard lock, i.e. CPU amplification
			// during exactly the flood the limiter should be stopping.
			const maxEvictProbes = 32
			var victim rlKey
			var oldest time.Time
			first := true
			probed := 0
			for k, v := range sh.buckets {
				if first || v.last.Before(oldest) {
					victim, oldest, first = k, v.last, false
				}
				if probed++; probed >= maxEvictProbes {
					break
				}
			}
			if first || now.Sub(oldest) <= rlIdleEvict {
				sh.mu.Unlock()
				return false
			}
			delete(sh.buckets, victim)
		}
		b = &tokenBucket{tokens: float64(burst), last: now}
		sh.buckets[k] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	b.last = now
	b.tokens += elapsed * qps
	if b.tokens > float64(burst) {
		b.tokens = float64(burst)
	}
	if b.tokens >= 1 {
		b.tokens--
		sh.mu.Unlock()
		return true
	}
	b.refused++
	sh.mu.Unlock()
	return false
}

// refusalsTopN bounds the per-client refusal list shipped in stats (and
// therefore the dashboard dialog): enough to see the top talkers, small
// enough that a spoofed-source flood cannot bloat the payload.
const refusalsTopN = 50

// refusals returns the top-n clients by refused queries, highest first.
// Ties break on client key so the order is stable. Clients with no refusals
// are omitted; denials in the saturated-table fail-closed path carry no
// bucket and are therefore unattributed (the cumulative counter still
// includes them).
func (rl *rateLimiter) refusals(n int) []control.ClientRefusals {
	var out []control.ClientRefusals
	for i := range rl.shards {
		sh := &rl.shards[i]
		sh.mu.Lock()
		for k, b := range sh.buckets {
			if b.refused > 0 {
				out = append(out, control.ClientRefusals{Client: k.String(), Refused: b.refused})
			}
		}
		sh.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Refused != out[j].Refused {
			return out[i].Refused > out[j].Refused
		}
		return out[i].Client < out[j].Client
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

// rateLimitKey returns the rate-limiter bucket key for ip: the full address
// for IPv4, the /64 prefix for IPv6 (one /64 is typically one LAN/host, so
// bucketing the full /128 would let a single host mint 2^64 buckets while
// bucketing coarser than /64 would throttle unrelated customers sharing a
// prefix). Callers must keep the full IP for policy lookup; only the bucket
// key is masked.
func rateLimitKey(ip net.IP) rlKey {
	if ip == nil {
		return rlKey{}
	}
	var k rlKey
	if ip4 := ip.To4(); ip4 != nil {
		copy(k.b[:4], ip4)
		k.n = 4
		return k
	}
	ip16 := ip.To16()
	if ip16 == nil {
		// Not a valid address: no bucket (never a shared "<nil>" bucket).
		return rlKey{}
	}
	// Mask to /64 so one host cannot mint 2^64 buckets; bytes 8..15 stay
	// zero, which is what the rendered key used to contain.
	copy(k.b[:8], ip16[:8])
	k.n = 16
	return k
}
