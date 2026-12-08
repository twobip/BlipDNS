// Package config loads blipd configuration from YAML with sane defaults.
package config

import (
	"bytes"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/twobip/BlipDNS/internal/filter"
	"github.com/twobip/BlipDNS/internal/upstream"
	"gopkg.in/yaml.v3"
)

// Config is the blipd YAML configuration.
type Config struct {
	DNSAddr        string   `yaml:"dns_addr"`
	DoHAddr        string   `yaml:"doh_addr"`
	CertFile       string   `yaml:"cert_file"`
	KeyFile        string   `yaml:"key_file"`
	DoHTLS         bool     `yaml:"doh_tls"`          // serve DoH over HTTPS on DoHAddr (self-signed cert auto-generated when CertFile/KeyFile unset)
	DoHHTTPAddr    string   `yaml:"doh_http_addr"`    // additional plain-HTTP DoH listener ("" = off)
	RateLimitQPS   int      `yaml:"rate_limit_qps"`   // per-client DNS QPS limit (0 = unlimited; stock default 20)
	RateLimitBurst int      `yaml:"rate_limit_burst"` // per-client burst above QPS (0 = auto = QPS, min 1)
	SlowQueryMS    int      `yaml:"slow_query_ms"`    // log one diagnostic line per query slower than this (0 = off)
	TLSDir         string   `yaml:"tls_dir"`          // where a generated self-signed DoH cert/key are persisted
	DoHSANs        []string `yaml:"doh_san"`          // extra DNS names/IPs the generated self-signed DoH cert must cover (e.g. an HA VIP); changing it regenerates the pair
	AdminAddr      string   `yaml:"admin_addr"`
	AdminToken     string   `yaml:"admin_token"`
	// AdminAllowUnpinnedRemote accepts the risk of a static admin_token on a
	// non-loopback admin_addr. A static token has no claim-code step, so the
	// management API cannot pin itself to a controller (adoptedBy stays
	// empty): every peer that can reach the listener and knows the token has
	// full control. Loopback binds and claim-code adoption need no ack.
	AdminAllowUnpinnedRemote bool                      `yaml:"admin_allow_unpinned_remote"`
	AdminSocket              string                    `yaml:"admin_socket"`     // local Unix socket for passwordless admin (0600, blipd user; "" = off)
	TrustedProxies           []string                  `yaml:"trusted_proxies"`  // CIDRs/IPs allowed to supply X-Forwarded-For / CF-Connecting-IP to DoH
	AllowedNetworks          []string                  `yaml:"allowed_networks"` // recursion ACL: CIDRs/IPs allowed to recurse; empty on a non-loopback bind defaults to local networks (warn), open only with open_recursion
	OpenRecursion            bool                      `yaml:"open_recursion"`   // explicit ack for empty allowed_networks on a non-loopback bind (fail closed without it)
	StateFile                string                    `yaml:"state_file"`       // persists "adopted" so the claim code isn't regenerated
	InstanceID               string                    `yaml:"instance_id"`      // stable id shown to the controller
	DNSSEC                   bool                      `yaml:"dnssec"`           // delegate validation to authenticated (DoT/DoH) upstreams and honor their AD bit; blipd does not validate signatures itself
	Upstream                 string                    `yaml:"upstream"`
	UpstreamServers          []upstream.UpstreamServer `yaml:"upstream_servers"`       // named upstream pool (priority 0 = route-only)
	UpstreamRoutes           []upstream.UpstreamRoute  `yaml:"upstream_routes"`        // conditional forwarding (qname/client -> server)
	UpstreamBootstrap        []upstream.UpstreamServer `yaml:"upstream_bootstrap"`     // DNS servers used to resolve DoH upstream hostnames (UDP or DoH)
	CacheCap                 time.Duration             `yaml:"cache_cap"`              // max TTL for cached responses
	CacheSize                int                       `yaml:"cache_size"`             // max cached responses in RAM (0 = bounded default of 100k, never unlimited)
	BlocklistURL             string                    `yaml:"blocklist_url"`          // AdBlock Plus feed URL (optional, legacy single)
	BlocklistURLs            []string                  `yaml:"blocklist_urls"`         // one or more ABP/hosts feeds (Pi-hole style)
	BlocklistUpdateHours     int                       `yaml:"blocklist_update_hours"` // refresh interval (0 = no auto-refresh)
	BlocklistCacheFile       string                    `yaml:"blocklist_cache_file"`   // persisted snapshot restored into RAM at startup
	RecordsCacheFile         string                    `yaml:"records_cache_file"`     // persisted snapshot of local + client-group records restored at startup (local names survive a restart without the controller)
	Default                  *filter.Policy            `yaml:"default_policy"`
	Policies                 []*filter.Policy          `yaml:"policies"`
}

// DefaultRateLimitQPS is the stock per-client DNS QPS limit. A fresh blipd
// must shed load out of the box; explicit 0 still disables the limiter.
const DefaultRateLimitQPS = 20

// maxBlocklistUpdateHours bounds blocklist_update_hours: beyond this the
// time.Duration conversion overflows int64 nanoseconds (panicking NewTicker),
// and no operator means "refresh every N centuries".
const maxBlocklistUpdateHours = 87600 // 10 years

// Default returns a configuration that works out of the box (listens on
// localhost, forwards to Cloudflare over UDP with DoH failover).
func Default() *Config {
	return &Config{
		DNSAddr:            "127.0.0.1:5353",
		DoHAddr:            "127.0.0.1:8443",
		DoHTLS:             true,
		TLSDir:             "/var/lib/blipd",
		AdminAddr:          "127.0.0.1:8444",
		AdminSocket:        "/var/lib/blipd/blipd.sock",
		Upstream:           "https://1.1.1.1/dns-query udp://1.1.1.1:53",
		RateLimitQPS:       DefaultRateLimitQPS,
		CacheCap:           1 * time.Hour,
		CacheSize:          10000,
		BlocklistCacheFile: "/var/lib/blipd/blocklist.cache",
		RecordsCacheFile:   "/var/lib/blipd/records.cache",
	}
}

// Load reads YAML from path, then applies defaults for any unset field.
func Load(path string) (*Config, error) {
	c := Default()
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("config: read %s: %w", path, err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(c); err != nil {
			return nil, fmt.Errorf("config: parse %s: %w", path, err)
		}
	}
	if c.CacheCap <= 0 {
		c.CacheCap = time.Hour
	}
	// blocklist_update_hours feeds time.NewTicker, which panics on a
	// non-positive interval and overflows time.Duration (int64ns) past
	// ~2.5M hours. Negative is a typo (0 already means "no auto-refresh");
	// absurd values are reset to the default (off) with a warning.
	if c.BlocklistUpdateHours < 0 {
		return nil, fmt.Errorf("config: blocklist_update_hours must be >= 0 (0 = no auto-refresh)")
	}
	if c.BlocklistUpdateHours > maxBlocklistUpdateHours {
		log.Printf("config: WARNING blocklist_update_hours %d absurd (> %d); auto-refresh disabled", c.BlocklistUpdateHours, maxBlocklistUpdateHours)
		c.BlocklistUpdateHours = 0
	}
	// Fail closed on memory-exhaustion typos: a negative cache_size would
	// otherwise slip past cache.New into truly unbounded growth, and a
	// negative rate_limit_qps would silently leave the limiter off.
	if c.CacheSize < 0 {
		return nil, fmt.Errorf("config: cache_size must be >= 0 (0 = bounded default)")
	}
	if c.RateLimitQPS < 0 {
		return nil, fmt.Errorf("config: rate_limit_qps must be >= 0 (0 = unlimited)")
	}
	// Fail closed on copy-pasted placeholder tokens: an operator who copies
	// the example config verbatim would otherwise run with a publicly known
	// management token. Empty is fine (claim-code bootstrap / ephemeral).
	tok := strings.TrimSpace(c.AdminToken)
	low := strings.ToLower(tok)
	if low == "test-token" || low == "replace-me-with-a-secret-token" ||
		low == "__blip_admin_token__" || strings.HasPrefix(low, "replace-me") {
		return nil, fmt.Errorf("config: admin_token is a placeholder; generate one with: openssl rand -hex 32")
	}
	if tok != "" && len(tok) < 32 {
		log.Printf("config: WARNING admin_token is only %d characters; use 32+ random bytes (openssl rand -hex 32)", len(tok))
	}
	return c, nil
}

// WarnConfigPerms logs a warning if the config file is world-accessible or
// group-writable, since it may hold tokens or credentials. Group-readable
// (e.g. root:blip 0640, the blipd deployment mode so the daemon can read its
// config without being able to rewrite it) is accepted: only owner and group
// members can read, and the service group has no login shell.
func WarnConfigPerms(prog, path string) {
	if path == "" {
		WarnEnvCredentials(prog)
		return
	}
	fi, err := os.Stat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("%s: cannot stat config %s: %v", prog, path, err)
		}
		WarnEnvCredentials(prog)
		return
	}
	if m := fi.Mode().Perm(); m&0o007 != 0 || m&0o020 != 0 {
		log.Printf("%s: WARNING: config file %s is world-accessible or group-writable (mode %04o); it may contain credentials. Use `chmod 600 %s` (or root-owned 0640).", prog, path, m, path)
	}
	WarnEnvCredentials(prog)
}

// WarnEnvCredentials warns when dashboard credentials travel via the
// environment (BLIPC_USER/BLIPC_PASS/BLIPC_PASS_HASH): they are visible in
// /proc/<pid>/environ, process audit logs and (when exported in a shell)
// shell history. Prefer the config file with mode 0600. Mirrors the
// blipctl --token/BLIP_TOKEN ps warning.
func WarnEnvCredentials(prog string) {
	for _, kv := range []struct{ key, hint string }{
		{"BLIPC_USER", "username"},
		{"BLIPC_PASS", "password"},
		{"BLIPC_PASS_HASH", "password hash"},
	} {
		if os.Getenv(kv.key) != "" {
			log.Printf("%s: WARNING: %s is set in the environment (%s visible via /proc/<pid>/environ and process audit); prefer the config file with mode 0600.", prog, kv.key, kv.hint)
		}
	}
}

// WarnPlainHTTP logs when a credential-bearing HTTP listener binds beyond
// loopback without TLS (secrets cross the wire in cleartext there).
// secretKind names what is exposed, e.g. "bearer tokens" or "session cookies".
func WarnPlainHTTP(prog, what, addr, secretKind string) {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	// Empty host (":8500") binds all interfaces — never loopback.
	if h == "127.0.0.1" || h == "::1" || h == "localhost" {
		return
	}
	log.Printf("%s: WARNING: %s on %s is plain HTTP on a non-loopback address; %s are sniffable. Terminate TLS in front of it.", prog, what, addr, secretKind)
}
