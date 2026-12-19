// Package control defines the management protocol shared by the blipd
// server (which exposes a management API) and the blipctl controller
// (which connects to managed instances). The controller initiates the
// connection, so blipd just needs to expose a small authenticated API.
package control

import (
	"time"

	"github.com/twobip/BlipDNS/internal/upstream"
)

// Policy mirrors filter.Policy over the wire.
type Policy struct {
	ID          string   `json:"id" yaml:"id"`
	Networks    []string `json:"networks" yaml:"networks"`
	Clients     []string `json:"clients" yaml:"clients"`
	Allow       []string `json:"allow" yaml:"allow"`
	Block       []string `json:"block" yaml:"block"`
	BlockAction string   `json:"block_action" yaml:"block_action"`
	Log         bool     `json:"log" yaml:"log"`
	Upstream    string   `json:"upstream" yaml:"upstream"`
}

// ---- request / response envelopes ----

type HealthResponse struct {
	OK      bool      `json:"ok"`
	Uptime  string    `json:"uptime"`
	Started time.Time `json:"started"`
	Version string    `json:"version"`
	// DroppedEvents counts WatchEvents dropped because a consumer could not
	// keep up. Non-zero is a signal that event delivery is falling behind.
	DroppedEvents int64 `json:"dropped_events"`
}

// ClientRefusals is one client's rate-limited (REFUSED) query tally.
type ClientRefusals struct {
	Client  string `json:"client"`
	Refused uint64 `json:"refused"`
}

type StatsResponse struct {
	Cached         int    `json:"cached"`
	QueriesTotal   uint64 `json:"queries_total"`
	BlockedTotal   uint64 `json:"blocked_total"`
	UpstreamErr    uint64 `json:"upstream_errors"`
	Upstream       string `json:"upstream,omitempty"`
	BlocklistCount int    `json:"blocklist_count,omitempty"`
	BlocklistHash  uint64 `json:"blocklist_hash,omitempty"`
	// DohHTTPAddr is the additional plain-HTTP DoH listener address an
	// instance accepts ("" = off). Lets the controller reconcile it.
	DohHTTPAddr string `json:"doh_http_addr,omitempty"`
	// RateLimitQPS is the per-client DNS query rate limit in queries/second
	// applied by this instance (0 = unlimited). Reported so the controller can
	// reconcile it.
	RateLimitQPS int `json:"rate_limit_qps,omitempty"`
	// RateLimited counts queries dropped because they exceeded the per-client
	// rate limit.
	RateLimited uint64 `json:"rate_limited,omitempty"`
	// DNSSEC reports whether delegated DNSSEC is enabled on this instance.
	// Always serialized: false is a meaningful state the controller reconciles.
	DNSSEC bool `json:"dnssec"`
	// RefusedClients lists the top clients by rate-limited queries, highest
	// first. Bounded server-side so a spoofed-source flood cannot bloat the
	// stats payload.
	RefusedClients []ClientRefusals `json:"refused_clients,omitempty"`
	// AllowedNetworks is the instance's recursion ACL (CIDRs/IPs allowed to
	// recurse). Empty/nil means open recursion. Reported so the controller
	// can reconcile it.
	AllowedNetworks []string `json:"allowed_networks,omitempty"`
	// OpenRecursion is the instance's boot-time open-resolver ack: true
	// means blipd started with open_recursion set, i.e. an empty ACL on a
	// non-loopback bind answers the world instead of refusing to boot.
	OpenRecursion bool `json:"open_recursion,omitempty"`
	// DurationTotalUs is the cumulative answer time of every served query, in
	// microseconds. The controller deltas it across polls and divides by the
	// query delta — the dashboard's average response time.
	DurationTotalUs uint64 `json:"duration_total_us,omitempty"`
	// CacheSize exposes the instance's runtime cache size limit so the
	// controller can reconcile it (0 = unlimited).
	CacheSize int `json:"cache_size,omitempty"`
	// UpstreamServers / UpstreamRoutes / BootstrapServers expose the instance's
	// conditional-forwarding configuration so the controller can detect drift.
	UpstreamServers  []upstream.UpstreamServer `json:"upstream_servers,omitempty"`
	UpstreamRoutes   []upstream.UpstreamRoute  `json:"upstream_routes,omitempty"`
	BootstrapServers []upstream.UpstreamServer `json:"bootstrap_servers,omitempty"`
	// RecordsHash is a checksum of the instance's local DNS records so the
	// controller can detect drift (e.g. after a restart) and re-push them.
	RecordsHash uint64 `json:"records_hash,omitempty"`
	// GroupsHash is a checksum of the instance's client groups (including
	// their per-group records) so the controller can detect drift and re-push
	// them. Kept separate from RecordsHash so a new controller does not fight
	// an older blipd over a hash it cannot reproduce.
	GroupsHash uint64 `json:"groups_hash,omitempty"`
	// BlocklistScopeHash is a checksum of the instance's blocklist client-group
	// scope so the controller can detect drift and re-push it.
	BlocklistScopeHash uint64 `json:"blocklist_scope_hash,omitempty"`
}

// ListResponse returns the default (nil ID indicates default) plus all policies.
type ListResponse struct {
	Default  *Policy   `json:"default,omitempty"`
	Policies []*Policy `json:"policies"`
}

type SetPolicyRequest struct {
	Policy Policy `json:"policy"`
}

// SetDoHRequest toggles the optional plain-HTTP DoH listener. An empty
// http_addr disables it.
type SetDoHRequest struct {
	HTTPAddr string `json:"http_addr"`
}

// SetRateLimitRequest sets the per-client DNS query rate limit (QPS). A QPS of
// 0 disables rate limiting. Burst is the maximum burst above QPS; if <= 0 it
// defaults to QPS (min 1).
type SetRateLimitRequest struct {
	QPS   int `json:"qps"`
	Burst int `json:"burst,omitempty"`
}

// SetDNSSECRequest toggles delegated DNSSEC (validation is performed by
// trusted upstreams, not by blipd).
type SetDNSSECRequest struct {
	Enabled bool `json:"enabled"`
}

// SetACLRequest replaces the instance's recursion ACL (CIDRs/IPs allowed to
// recurse). An empty list opens recursion (answered for any client).
type SetACLRequest struct {
	Networks []string `json:"networks"`
}

// SetCacheRequest tunes the instance's response cache size: the max cached
// responses in RAM (0 = unlimited).
type SetCacheRequest struct {
	Size int `json:"size"`
}

// PurgeCacheResponse reports how many cached responses were dropped.
type PurgeCacheResponse struct {
	Purged int `json:"purged"`
}

// SetUpstreamRequest replaces the instance's upstream pool and conditional
// forwarding routes. Servers with priority 0 are route-only; an empty request
// reverts the instance to its local (config-file) upstream. Bootstrap lists
// the DNS servers used to resolve the hostnames of DoH upstream servers
// before dialing them.
type SetUpstreamRequest struct {
	Servers   []upstream.UpstreamServer `json:"servers"`
	Routes    []upstream.UpstreamRoute  `json:"routes"`
	Bootstrap []upstream.UpstreamServer `json:"bootstrap"`
}

// domains (already normalized, plain "domain" or "*.root" wildcard entries).
// Allowed lists a whitelist that takes precedence over the blocked domains.
type SetBlocklistRequest struct {
	Domains []string `json:"domains"`
	Allowed []string `json:"allowed,omitempty"`
}

type DeletePolicyRequest struct {
	ID string `json:"id"`
}

type AckResponse struct {
	OK  bool   `json:"ok"`
	Msg string `json:"msg,omitempty"`
}

// Answer is a single resource record returned in a DNS response. Type is the
// textual RR type (e.g. "A", "AAAA", "TXT", "CNAME", "MX"); Data is the rdata
// rendered as it would appear on the wire (minus the owner name), e.g. an IP,
// a quoted TXT string, or "10.0.0.1, preference=10" for MX. TTL is the
// remaining TTL in seconds (0 if unknown).
type Answer struct {
	Type string `json:"type"`
	Data string `json:"data"`
	TTL  int    `json:"ttl,omitempty"`
}

// LogsResponse carries the blipd process-log tail, oldest first.
type LogsResponse struct {
	Lines []string `json:"lines"`
}

// WatchEvent is streamed by GET /api/v1/watch as SSE.
type WatchEvent struct {
	Type   string         `json:"type"` // "stats" | "block" | "pass" | "error"
	At     time.Time      `json:"at"`
	Stats  *StatsResponse `json:"stats,omitempty"`
	Client string         `json:"client,omitempty"`
	Domain string         `json:"domain,omitempty"`
	// Proto is the listener that received the query: ProtoDoH or ProtoDNS.
	Proto string `json:"proto,omitempty"`
	// QType is the queried RR type as a textual mnemonic (e.g. "A", "AAAA",
	// "TXT", "MX", "CNAME", "SRV"); derived from the DNS question.
	QType string   `json:"q_type,omitempty"`
	IPs   []string `json:"ips,omitempty"`
	// Answers carries every resource record in the response in display form,
	// so non-address answers (TXT, CNAME, MX, SRV, ...) are preserved instead
	// of collapsing to A/AAAA addresses alone. Omitted when empty.
	Answers []Answer `json:"answers,omitempty"`
	// Msg carries the error detail for type "error".
	Msg string `json:"msg,omitempty"`
	// DurationUs is how long the query took to answer, in microseconds.
	// Cached reports whether the answer was served from the response cache.
	DurationUs int64 `json:"duration_us,omitempty"`
	Cached     bool  `json:"cached,omitempty"`
	// DNSSEC reports that the upstream answer was DNSSEC-validated (AD=1),
	// even when the client did not ask for the AD bit. False for local,
	// blocked, or error answers.
	DNSSEC bool `json:"dnssec,omitempty"`
	// Upstream names the resolver that answered a "pass" event (e.g.
	// "auto (DoH)" or "Local (udp://...)"); "" when unknown or cache-served.
	Upstream string `json:"upstream,omitempty"`
	// BlockList identifies the source of a "block" decision: "global" for the
	// merged blocklist, "policy:<id>" for a per-client policy, or "".
	BlockList string `json:"blocklist,omitempty"`
}

// Query transport identities shared by blipd (producer) and blipc
// (query-log filter): the listener that received the query.
const (
	ProtoDNS = "dns" // classic DNS (UDP/TCP)
	ProtoDoH = "doh" // DNS-over-HTTPS
)

// ---- adoption (claim-code bootstrap) ----

// AdoptStatus reports whether the instance is already adopted.
type AdoptStatus struct {
	Adopted    bool   `json:"adopted"`
	InstanceID string `json:"instance_id"`
	Version    string `json:"version"`
}

// AdoptRequest carries the one-time claim code from a controller.
type AdoptRequest struct {
	Code string `json:"code"`
}

// AdoptResponse returns the real admin token on success so the controller
// never needs the operator to copy/paste it.
type AdoptResponse struct {
	Adopted bool   `json:"adopted"`
	Token   string `json:"token,omitempty"`
	Message string `json:"message,omitempty"`
}

// RecordEntry is one static DNS record answered locally by blipd instead of
// being forwarded upstream. Type is the textual RR mnemonic ("A", "AAAA",
// "CNAME"); Value is the rdata (an IP, or a target name for CNAME); TTL is the
// cache lifetime in seconds (0 = server default, 60s).
type RecordEntry struct {
	Domain string `json:"domain"`
	Type   string `json:"type"`
	Value  string `json:"value"`
	TTL    int    `json:"ttl,omitempty"`
}

// RecordsResponse is the GET /api/v1/records payload.
type RecordsResponse struct {
	Records []RecordEntry `json:"records"`
}

// SetRecordsRequest replaces a blipd instance's local DNS records. An empty
// records slice clears all local records.
type SetRecordsRequest struct {
	Records []RecordEntry `json:"records"`
}

// ClientGroup is a named set of clients that get their own local DNS records
// (split-horizon views). Networks are source CIDRs matched longest-prefix
// first; Clients are optional DoH client IDs that break ties between groups
// whose networks match with equal specificity (the same rule filter.Policy
// uses, so an ID alone never selects a group). A network or client entry
// prefixed with "!" is an exclusion: it subtracts that client from this group
// only. A group's records are answered before the instance's fleet-wide local
// records, so a group can shadow a global name for its clients only.
type ClientGroup struct {
	ID       string        `json:"id" yaml:"id"`
	Name     string        `json:"name,omitempty" yaml:"name,omitempty"`
	Networks []string      `json:"networks" yaml:"networks"`                   // CIDR strings
	Clients  []string      `json:"clients,omitempty" yaml:"clients,omitempty"` // DoH client IDs (prefix optional)
	Records  []RecordEntry `json:"records" yaml:"records"`
}

// ClientGroupsResponse is the GET /api/v1/clientgroups payload.
type ClientGroupsResponse struct {
	Groups []ClientGroup `json:"groups"`
}

// SetClientGroupsRequest replaces a blipd instance's client groups. An empty
// groups slice clears them (every client then uses the fleet-wide records).
type SetClientGroupsRequest struct {
	Groups []ClientGroup `json:"groups"`
}
