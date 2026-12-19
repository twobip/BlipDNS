package control

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/twobip/BlipDNS/internal/blocklist"
	"github.com/twobip/BlipDNS/internal/cache"
	"github.com/twobip/BlipDNS/internal/filter"
)

// Server exposes the authenticated management API for a blipd instance.
// It also exposes an unauthenticated claim-code adoption handshake so a
// controller can bootstrap trust once without the operator copying tokens.
type Server struct {
	token     string
	tokenMu   sync.RWMutex
	store     *filter.Store
	cache     *cache.Cache
	stats     *Counters
	blocklist *blocklist.Blocklist
	started   time.Time
	version   string
	// logRing retains the process-log tail served by /api/v1/logs
	// (nil = unavailable, e.g. in tests that never set one).
	logRing  *LogRing
	mu       sync.RWMutex
	watchMu  sync.Mutex
	watchers map[chan WatchEvent]struct{}
	// watchCount mirrors len(watchers) as an atomic so the DNS hot path can
	// skip building WatchEvents entirely when no consumer is streaming.
	watchCount atomic.Int64

	// droppedEvents counts WatchEvents dropped because a consumer's buffer was
	// full. The send is non-blocking so the DNS hot path is never stalled.
	droppedEvents atomic.Int64

	// blocklistCachePath persists a received blocklist to disk so a restart
	// keeps blocking without waiting for the controller to re-push.
	blocklistCachePath string

	// adoption (claim-code bootstrap)
	adoptMu    sync.Mutex
	adopted    bool
	claimCode  string
	stateFile  string
	instanceID string
	// claimIssuedAt bounds how long the one-time claim code stays valid.
	// Without a TTL a bundle leaked before adoption stays redeemable forever,
	// and the first redeemer is pinned as the controller and receives the
	// management token. Zero means "no TTL" (tests/hand-built servers).
	claimIssuedAt time.Time
	// bundleURL is the management URL baked into the adopt bundle (set by
	// the embedder, which owns listen-address knowledge). Empty = the
	// adopt-code file holds a bare code, as before.
	bundleURL string
	// adoptFails tracks bad claim-code guesses per source IP, so one
	// attacker burning guesses can't lock out the real operator (and a
	// distributed guesser is still capped by the same small budget each).
	adoptFails map[string]*adoptFail
	// adoptedBy pins the management API to the controller that claimed the
	// instance (peer IP at adoption time, persisted in the state file).
	// Empty = unpinned (pre-pin state files, static-token setups).
	// Loopback peers always bypass the pin so box-local reset keeps working.
	adoptedBy string

	// authFails tracks bad bearer-token guesses per source IP (brute-force
	// guard on the management API): 5 fails => 5min 429. Reset on success.
	// Guarded by authMu (hot path: every authenticated request).
	authMu    sync.Mutex
	authFails map[string]*adoptFail

	// lastRestart tracks the last successful /api/v1/restart so rapid
	// double-clicks (or a retry loop) cannot reboot-loop the node: 30s
	// cooldown, 429 when too soon.
	lastRestart atomic.Int64 // unix nanos; 0 = never

	// ctrls are the runtime pieces of blipd the management API drives,
	// wired incrementally (DNS pieces at construction, host pieces later).
	ctrls Controllers
}

// Controllers bundles the runtime pieces of blipd the management API
// reconfigures live. Each is nil until wired (e.g. API-only mode).
type Controllers struct {
	DoH            DoHController
	RateLimit      RateLimitController
	DNSSEC         DNSSECController
	ACL            ACLController
	Cache          CacheController
	Records        RecordController
	Groups         ClientGroupController
	BlocklistScope BlocklistScopeController
	Upstream       LocalResolverController
	HA             HAController
	Update         UpdateController
}

// controllers snapshots the wired controllers.
func (s *Server) controllers() Controllers {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ctrls
}

// DoHController is the piece of the DNS server the management API can reconfigure
// at runtime: the optional plain-HTTP DoH listener address ("" = off). The
// controller reports it back via stats so its poll loop can converge it.
type DoHController interface {
	SetDoHHTTPAddr(addr string) error
	DoHHTTPAddr() string
}

// SetDoHController wires the DNS server (which owns its DoH listeners) into
// the management API so Settings changes can toggle plain-HTTP DoH live.
func (s *Server) SetDoHController(c DoHController) {
	s.mu.Lock()
	s.ctrls.DoH = c
	s.mu.Unlock()
}

// RateLimitController is the piece of the DNS server the management API can
// reconfigure at runtime: the per-client query rate limit (QPS). The controller
// reports it back via stats so its poll loop can converge it.
type RateLimitController interface {
	SetRateLimit(qps, burst int) error
	RateLimitQPS() int
	// Refusals returns the top clients by rate-limited queries, highest
	// first (bounded; "" when the limiter is disabled).
	Refusals() []ClientRefusals
}

// SetRateLimitController wires the DNS server (which owns its rate limiter)
// into the management API so Settings changes can tune the per-client rate
// limit live.
func (s *Server) SetRateLimitController(c RateLimitController) {
	s.mu.Lock()
	s.ctrls.RateLimit = c
	s.mu.Unlock()
}

// DNSSECController is the piece of the DNS server the management API can
// reconfigure at runtime: delegated DNSSEC on/off. The controller reports it
// back via stats so its poll loop can converge it after a restart.
type DNSSECController interface {
	SetDNSSEC(enabled bool)
	DNSSECEnabled() bool
}

// SetDNSSECController wires the DNS server (which owns the DNSSEC mode and
// cache) into the management API so Settings changes can toggle it live.
func (s *Server) SetDNSSECController(c DNSSECController) {
	s.mu.Lock()
	s.ctrls.DNSSEC = c
	s.mu.Unlock()
}

// ACLController is the piece of the DNS server the management API can
// reconfigure at runtime: the recursion ACL (CIDRs/IPs allowed to recurse).
// The controller reports it back via stats so its poll loop can converge it.
type ACLController interface {
	SetAllowedNetworks(networks []string) error
	AllowedNetworks() []string
	OpenRecursion() bool
}

// SetACLController wires the DNS server (which owns its recursion ACL) into
// the management API so Settings changes can restrict open recursion live.
func (s *Server) SetACLController(c ACLController) {
	s.mu.Lock()
	s.ctrls.ACL = c
	s.mu.Unlock()
}

// CacheController is the piece of the DNS server the management API can tune
// at runtime: the response cache size limit and an explicit purge. The
// controller reports the config back via stats so its poll loop can converge it.
type CacheController interface {
	SetCacheConfig(size int) error
	CacheSize() int
	PurgeCache()
}

// SetCacheController wires the DNS server (which owns the response cache) into
// the management API so Settings changes can tune it live.
func (s *Server) SetCacheController(c CacheController) {
	s.mu.Lock()
	s.ctrls.Cache = c
	s.mu.Unlock()
}

// SetRecordController wires the DNS server's local-record store into the
// management API so records can be managed at runtime by the controller.
func (s *Server) SetRecordController(c RecordController) {
	s.mu.Lock()
	s.ctrls.Records = c
	s.mu.Unlock()
}

// SetClientGroupController wires the DNS server's group-scoped record store
// into the management API so client groups can be managed at runtime by the
// controller.
func (s *Server) SetClientGroupController(c ClientGroupController) {
	s.mu.Lock()
	s.ctrls.Groups = c
	s.mu.Unlock()
}

// BlocklistScopeController is the piece of the DNS server the management API
// can reconfigure at runtime: which client groups the global blocklist
// applies to. The controller reports a hash back via stats to reconcile it.
type BlocklistScopeController interface {
	SetBlocklistScope(scope BlocklistScope) error
	BlocklistScope() BlocklistScope
	BlocklistScopeHash() uint64
}

// SetBlocklistScopeController wires the DNS server's blocklist scope into the
// management API so the controller can push and reconcile it.
func (s *Server) SetBlocklistScopeController(c BlocklistScopeController) {
	s.mu.Lock()
	s.ctrls.BlocklistScope = c
	s.mu.Unlock()
}

func (s *Server) SetLocalResolverController(c LocalResolverController) {
	s.mu.Lock()
	s.ctrls.Upstream = c
	s.mu.Unlock()
}

// SetHAController wires the local keepalived/VRRP manager into the API.
func (s *Server) SetHAController(c HAController) {
	s.mu.Lock()
	s.ctrls.HA = c
	s.mu.Unlock()
}

// SetUpdateController wires the local updater into the management API.
func (s *Server) SetUpdateController(c UpdateController) {
	s.mu.Lock()
	s.ctrls.Update = c
	s.mu.Unlock()
}

// NewServerWithBlocklist builds a management API server that can also receive
// a controller-managed global blocklist (nil disables the endpoint).
func NewServerWithBlocklist(token string, store *filter.Store, c *cache.Cache, stats *Counters, version string, bl *blocklist.Blocklist) *Server {
	return &Server{
		token:     token,
		store:     store,
		cache:     c,
		stats:     stats,
		blocklist: bl,
		started:   time.Now(),
		version:   version,
		watchers:  make(map[chan WatchEvent]struct{}),
	}
}

// SetLogRing attaches the process-log tail served by /api/v1/logs.
// Guarded by mu: handleLogs reads it per request.
func (s *Server) SetLogRing(r *LogRing) { s.mu.Lock(); s.logRing = r; s.mu.Unlock() }

// ConfigureAdoption initialises the claim-code handshake. If a prior adopted
// state file exists the instance is treated as already adopted (the claim code
// is not regenerated). Otherwise a fresh one-time code is generated and logged
// to the local journal only.
func (s *Server) ConfigureAdoption(stateFile, instanceID string) {
	s.adoptMu.Lock()
	defer s.adoptMu.Unlock()
	s.stateFile = stateFile
	if instanceID == "" {
		if h, err := os.Hostname(); err == nil {
			instanceID = h
		}
	}
	s.instanceID = instanceID

	if stateFile != "" {
		if b, err := os.ReadFile(stateFile); err == nil {
			var st struct {
				Adopted      bool   `json:"adopted"`
				InstanceID   string `json:"instance_id"`
				Token        string `json:"token,omitempty"`
				ControllerIP string `json:"controller_ip,omitempty"`
			}
			if json.Unmarshal(b, &st) == nil && st.Adopted {
				s.adopted = true
				s.claimCode = ""
				s.adoptedBy = st.ControllerIP
				if st.Token != "" {
					// The operator's config is authoritative: a rotated
					// admin_token must win over the persisted one, otherwise
					// a leaked token can never be revoked.
					s.tokenMu.Lock()
					cur := s.token
					if cur == "" {
						s.token = st.Token
					}
					s.tokenMu.Unlock()
					if cur != "" && cur != st.Token {
						log.Printf("blipd: WARNING: %s holds a different token than admin_token; the config token wins. Persisting it to complete rotation.", stateFile)
						s.persistAdopted(true)
					}
				}
				log.Printf("blipd: management already adopted (state %s); claim code not required", stateFile)
				return
			}
		}
	}

	// A token explicitly configured by the operator is already an established
	// trust relationship. Do not require the claim-code bootstrap in that case;
	// otherwise instances added with their admin_token remain misleadingly
	// "pending" forever in the controller.
	s.tokenMu.RLock()
	hasToken := s.token != ""
	s.tokenMu.RUnlock()
	if hasToken {
		s.adopted = true
		s.claimCode = ""
		s.persistAdopted(true)
		log.Printf("blipd: management token configured statically; claim-code adoption not required")
		return
	}

	s.tokenMu.Lock()
	s.token = genToken()
	s.tokenMu.Unlock()
	log.Printf("blipd: WARNING no admin_token configured; generated ephemeral token (set admin_token in config to persist)")
	s.genClaim()
}

func (s *Server) genClaim() {
	s.claimCode = genClaimCode()
	s.claimIssuedAt = time.Now()
	s.adopted = false
	// M9: do NOT log the code value — it is a secret. Box-local retrieval is
	// via the 0600 adopt-code file + one-time stdout in cmd/blipd. Both
	// callers hold adoptMu, so the locked path variant is safe here.
	log.Printf("blipd: adoption code generated (see %s 0600, printed once to stdout)", s.adoptCodePathLocked())
}

// claimCodeTTL bounds the claim-code (and therefore adopt-bundle) lifetime.
// Long enough for an operator to copy the bundle and paste it into the
// controller, short enough that a bundle leaked before adoption is not a
// permanent grant of full management control.
const claimCodeTTL = 15 * time.Minute

// claimExpiredLocked reports whether the active claim code has aged out.
// Caller must hold adoptMu. A zero issue time means "no TTL" (tests and
// servers built by hand rather than through genClaim).
func (s *Server) claimExpiredLocked() bool {
	return !s.claimIssuedAt.IsZero() && time.Since(s.claimIssuedAt) > claimCodeTTL
}

func (s *Server) persistAdopted(adopted bool) {
	if s.stateFile == "" {
		return
	}
	if !adopted {
		_ = os.Remove(s.stateFile)
		return
	}
	b, _ := json.Marshal(struct {
		Adopted      bool      `json:"adopted"`
		InstanceID   string    `json:"instance_id"`
		Token        string    `json:"token,omitempty"`
		ControllerIP string    `json:"controller_ip,omitempty"`
		AdoptedAt    time.Time `json:"adopted_at"`
	}{Adopted: true, InstanceID: s.instanceID, Token: s.currentToken(), ControllerIP: s.adoptedBy, AdoptedAt: time.Now()})
	// 0600: state holds the management token, so no group/world access.
	if err := os.WriteFile(s.stateFile, b, 0600); err != nil {
		log.Printf("blipd: warning: cannot persist adoption state to %s: %v", s.stateFile, err)
	}
	// WriteFile never chmods an existing file; enforce 0600 in case the file
	// predates this mode (e.g. created before hardening). Best-effort, like the
	// querylog chmod — do not fail adoption over a defensive chmod.
	if err := os.Chmod(s.stateFile, 0600); err != nil {
		log.Printf("blipd: warning: cannot chmod adoption state %s: %v", s.stateFile, err)
	}
}

// HasWatchers reports whether any consumer is currently streaming events.
// Event producers check this (one atomic load) to skip building WatchEvent
// payloads — answer rendering, timestamps, slices — that no one would read.
func (s *Server) HasWatchers() bool {
	if s == nil {
		return false
	}
	return s.watchCount.Load() > 0
}

// Notify pushes a WatchEvent to all connected watchers. Sends are
// non-blocking and hold watchMu so handleWatch cannot close a channel
// mid-send (send-on-closed panic). A consumer that cannot keep up has events
// dropped and counted (see droppedEvents) rather than stalling the caller.
func (s *Server) Notify(e WatchEvent) {
	if s == nil || !s.HasWatchers() {
		return
	}
	s.watchMu.Lock()
	defer s.watchMu.Unlock()
	for ch := range s.watchers {
		select {
		case ch <- e:
		default:
			s.droppedEvents.Add(1)
		}
	}
}

// Handler returns the http.Handler for the management API. Every route except
// the adoption handshake requires the bearer token.
func (s *Server) Handler() http.Handler {
	return s.handler(false)
}

// LocalHandler returns the management API handler for the local Unix socket.
// The peer is already authorized by the socket's filesystem permissions (0600,
// owned by the blipd user — i.e. root or the service account), so the bearer
// token and controller pin are not required. It serves the exact same routes;
// only the auth gate differs. Never serve this handler on TCP.
func (s *Server) LocalHandler() http.Handler {
	return s.handler(true)
}

// ServeTLS serves the management API over TLS (e.g. when the operator
// provides a management certificate via certFile/keyFile). Plain-HTTP serving
// via Handler()/LocalHandler() is unchanged — this only adds the opt-in TLS
// listener, so existing http:// loopback and LAN use keeps working.
func (s *Server) ServeTLS(addr, certFile, keyFile string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		// No WriteTimeout: /api/v1/watch streams events indefinitely and a
		// whole-response write deadline would kill idle streams.
		ReadTimeout: 10 * time.Second,
		IdleTimeout: 60 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			CipherSuites: []uint16{
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			},
			PreferServerCipherSuites: true,
		},
	}
	return srv.ListenAndServeTLS(certFile, keyFile)
}

// handler builds the management API mux. local must only be true for the Unix
// socket listener, where the OS filesystem permissions are the auth boundary
// (Pi-hole model: privileged local access needs no password).
func (s *Server) handler(local bool) http.Handler {
	auth := s.auth
	if local {
		// The Unix socket's filesystem permissions are the auth boundary,
		// so the bearer token (and controller pin) are not required. This
		// also works when no token is configured at all.
		auth = func(h http.HandlerFunc) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) { h(w, r) }
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/health", auth(s.handleHealth))
	mux.HandleFunc("/api/v1/stats", auth(s.handleStats))
	mux.HandleFunc("/api/v1/policies", auth(s.handleListPolicies))
	mux.HandleFunc("/api/v1/policy", auth(s.handlePolicy))
	mux.HandleFunc("/api/v1/blocklist", auth(s.handleBlocklist))
	mux.HandleFunc("/api/v1/blocklist/scope", auth(s.handleBlocklistScope))
	mux.HandleFunc("/api/v1/doh", auth(s.handleDoH))             // toggle plain-HTTP DoH
	mux.HandleFunc("/api/v1/ratelimit", auth(s.handleRateLimit)) // per-client QPS
	mux.HandleFunc("/api/v1/dnssec", auth(s.handleDNSSEC))       // delegated DNSSEC on/off
	mux.HandleFunc("/api/v1/acl", auth(s.handleACL))             // recursion ACL
	mux.HandleFunc("/api/v1/upstream", auth(s.handleUpstream))   // conditional forwarding
	mux.HandleFunc("/api/v1/cache", auth(s.handleCache))         // cache size + auto-refresh
	mux.HandleFunc("/api/v1/cache/purge", auth(s.handleCachePurge))
	mux.HandleFunc("/api/v1/records", auth(s.handleRecords))           // local DNS records
	mux.HandleFunc("/api/v1/clientgroups", auth(s.handleClientGroups)) // per-client-group records
	mux.HandleFunc("/api/v1/ha/status", auth(s.handleHAStatus))
	mux.HandleFunc("/api/v1/ha", auth(s.handleHAConfig))
	mux.HandleFunc("/api/v1/ha/validate", auth(s.handleHAValidate))
	mux.HandleFunc("/api/v1/ha/apply", auth(s.handleHAApply))
	mux.HandleFunc("/api/v1/ha/disable", auth(s.handleHADisable))
	mux.HandleFunc("/api/v1/update", auth(s.handleUpdate))
	mux.HandleFunc("/api/v1/restart", auth(s.handleRestart))
	mux.HandleFunc("/api/v1/logs", auth(s.handleLogs))
	mux.HandleFunc("/api/v1/watch", auth(s.handleWatch))
	// unauthenticated adoption handshake
	mux.HandleFunc("/api/v1/adopt/status", s.handleAdoptStatus)
	mux.HandleFunc("/api/v1/adopt", s.handleAdopt)
	mux.HandleFunc("/api/v1/adopt/reset", auth(s.handleAdoptReset))
	if !local {
		// No route enumeration oracle: unauthenticated hits on unknown
		// paths get the same 401 as known routes instead of 404.
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if s.currentToken() == "" {
				http.Error(w, "management API disabled", http.StatusServiceUnavailable)
				return
			}
			if !s.authenticated(r) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			http.NotFound(w, r)
		})
	}
	return s.withSecurityHeaders(mux)
}

// SecurityHeaders attaches defense-in-depth headers to every response,
// including error paths. Shared by the management API and the DoH handler:
// both serve machine-readable bodies (JSON / binary DNS), never HTML, so
// these are safe defaults.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		// Defense-in-depth: a restrictive CSP makes any future HTML-rendering
		// mistake inert.
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		// HSTS is only meaningful (and RFC 6797 permits it) over TLS, so skip
		// it on plain-HTTP listeners.
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// withSecurityHeaders adds the shared headers plus a body-size cap for the
// management API (the blocklist endpoint carries its own larger cap).
func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead && r.URL.Path != "/api/v1/blocklist" {
			r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		}
		next.ServeHTTP(w, r)
	}))
}

// checkToken compares the Authorization header against the bearer token in
// constant time ("Bearer " prefix optional).
func checkToken(hdr, want string) bool {
	tok := hdr
	if len(tok) > 7 && tok[:7] == "Bearer " {
		tok = tok[7:]
	}
	if tok == "" || want == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(tok), []byte(want)) == 1
}

func checkClaimCode(got, want string) bool {
	if got == "" || want == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func (s *Server) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.tokenMu.RLock()
		tok := s.token
		s.tokenMu.RUnlock()
		if tok == "" {
			http.Error(w, "management API disabled", http.StatusServiceUnavailable)
			return
		}
		src := adoptIP(r)
		// Credential first: a valid bearer token always succeeds, so a flood
		// of bad guesses can never lock out the legitimate controller.
		// The failure table is consulted/recorded only for bad credentials.
		if checkToken(r.Header.Get("Authorization"), tok) {
			// Success: clear this IP's failure state.
			s.authMu.Lock()
			if s.authFails != nil {
				delete(s.authFails, src)
			}
			s.authMu.Unlock()
			// Controller pin (set at claim-code adoption): only the adopting
			// controller — or box-local access — may drive the management API.
			s.adoptMu.Lock()
			pinned := s.adoptedBy
			s.adoptMu.Unlock()
			if peer := adoptIP(r); pinned != "" && peer != pinned && !isLoopbackAddr(peer) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			h(w, r)
			return
		}
		// Bad credential: loopback peers are never locked out (same-box
		// operator access must survive), everyone else feeds the limiter.
		if !isLoopbackAddr(src) {
			s.authMu.Lock()
			sweepAuthFailsLocked(s.authFails)
			if f := s.authFails[src]; f != nil && time.Now().Before(f.until) {
				s.authMu.Unlock()
				http.Error(w, "too many attempts; try again later", http.StatusTooManyRequests)
				return
			}
			if s.authFails == nil {
				s.authFails = make(map[string]*adoptFail)
			}
			// Bound the table so rotating source IPs cannot grow it forever.
			if len(s.authFails) >= maxAuthFailEntries {
				sweepAuthFailsLocked(s.authFails)
				if len(s.authFails) >= maxAuthFailEntries {
					evictOldestAuthFailLocked(s.authFails)
				}
			}
			f := s.authFails[src]
			if f == nil {
				f = &adoptFail{}
				s.authFails[src] = f
			}
			f.count++
			f.seen = time.Now()
			if f.count >= 5 {
				f.until = time.Now().Add(5 * time.Minute)
				f.count = 0
			}
			s.authMu.Unlock()
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, HealthResponse{
		OK:            true,
		Uptime:        time.Since(s.started).Round(time.Second).String(),
		Started:       s.started,
		Version:       s.version,
		DroppedEvents: s.droppedEvents.Load(),
	})
}

// handleLogs serves the retained process-log tail, oldest first.
// ?limit caps the lines (default/max = ring capacity).
func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.RLock()
	ring := s.logRing
	s.mu.RUnlock()
	if ring == nil {
		http.Error(w, "process logs unavailable", http.StatusServiceUnavailable)
		return
	}
	n := defaultLogRingCap
	if q := r.URL.Query().Get("limit"); q != "" {
		if v, err := strconv.Atoi(q); err == nil && v > 0 {
			n = min(v, defaultLogRingCap)
		}
	}
	writeJSON(w, LogsResponse{Lines: ring.Snapshot(n)})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	if s.stats == nil {
		writeJSON(w, &StatsResponse{})
		return
	}
	st := s.stats.Stats()
	if st != nil {
		if s.cache != nil {
			st.Cached = s.cache.Len()
		}
		// Add upstream from default policy
		if s.store != nil {
			if def, _ := s.store.All(); def != nil {
				st.Upstream = def.Upstream
			}
		}
		// Report the active global blocklist so the controller can detect drift.
		if s.blocklist != nil {
			st.BlocklistCount = s.blocklist.Count()
			st.BlocklistHash = s.blocklist.Checksum()
		}
		// Single controllers snapshot (was 5x RLock per /stats poll).
		ctrls := s.controllers()
		// Report the optional plain-HTTP DoH listener address so the
		// controller can converge it (and surface it in the UI / health).
		if dc := ctrls.DoH; dc != nil {
			st.DohHTTPAddr = dc.DoHHTTPAddr()
		}
		// Report the per-client rate limit so the controller can converge it
		// and surface it in the UI.
		if ifc := ctrls.RateLimit; ifc != nil {
			st.RateLimitQPS = ifc.RateLimitQPS()
			st.RefusedClients = ifc.Refusals()
		}
		// Report delegated DNSSEC mode so the controller can converge it
		// (e.g. after a restart) by re-pushing on drift.
		if dc := ctrls.DNSSEC; dc != nil {
			st.DNSSEC = dc.DNSSECEnabled()
		}
		// Report the recursion ACL so the controller can converge it
		// (e.g. after a restart) by re-pushing on drift.
		if ac := ctrls.ACL; ac != nil {
			st.AllowedNetworks = ac.AllowedNetworks()
			st.OpenRecursion = ac.OpenRecursion()
		}
		// Report the runtime cache size limit so the controller can converge
		// it after a restart.
		if cc := ctrls.Cache; cc != nil {
			st.CacheSize = cc.CacheSize()
		}
		// Report the local DNS record hash so the controller can converge them
		// (e.g. after a restart) by re-pushing on drift.
		if rc := ctrls.Records; rc != nil {
			if recs, err := rc.GetRecords(); err == nil {
				st.RecordsHash = RecordsHash(recs)
			}
		}
		// Report the client-group hash separately so a controller can
		// converge groups independently of the fleet-wide records (and an
		// older blipd without groups never fights a hash it cannot produce).
		// Hash in the store: GetClientGroups deep-copies every group and its
		// records, which is pure allocation on every poll. GroupsHash hashes
		// the immutable compiled state under its own lock.
		if gc := ctrls.Groups; gc != nil {
			st.GroupsHash = gc.GroupsHash()
		}
		if sc := ctrls.BlocklistScope; sc != nil {
			st.BlocklistScopeHash = sc.BlocklistScopeHash()
		}
	}
	s.addUpstreamStats(st)
	writeJSON(w, st)
}

// handleDoH toggles the optional plain-HTTP DoH listener at runtime. The
// controller pushes this from the Settings page; an empty http_addr disables it.
func (s *Server) handleDoH(w http.ResponseWriter, r *http.Request) {
	dc := s.controllers().DoH
	if dc == nil {
		http.Error(w, "doh settings not available on this instance", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]interface{}{"http_addr": dc.DoHHTTPAddr()})
	case http.MethodPut, http.MethodPost:
		var req SetDoHRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			log.Printf("blipd: management: bad request body: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if req.HTTPAddr != "" {
			if _, _, err := net.SplitHostPort(req.HTTPAddr); err != nil {
				http.Error(w, "invalid http_addr: must be host:port", http.StatusBadRequest)
				return
			}
		}
		if err := dc.SetDoHHTTPAddr(req.HTTPAddr); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, AckResponse{OK: true, Msg: "doh http addr set"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleRateLimit gets/sets the per-client DNS query rate limit (QPS). The
// controller pushes this from the Settings page; an empty/qps=0 disables it.
func (s *Server) handleRateLimit(w http.ResponseWriter, r *http.Request) {
	rc := s.controllers().RateLimit
	if rc == nil {
		http.Error(w, "rate limit control not available on this instance", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]interface{}{"qps": rc.RateLimitQPS()})
	case http.MethodPut, http.MethodPost:
		var req SetRateLimitRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			log.Printf("blipd: management: bad request body: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if req.QPS < 0 {
			http.Error(w, "qps must be >= 0", http.StatusBadRequest)
			return
		}
		// Upper bound: an absurd QPS is either a typo or abuse — it would
		// effectively disable the limiter and can overflow downstream burst
		// math. The controller enforces the same bound, so accepted fleet
		// values are always pushable.
		if req.QPS > maxMgmtRateLimit {
			http.Error(w, "qps too large (max 100000)", http.StatusBadRequest)
			return
		}
		if req.Burst < 0 {
			req.Burst = 0
		}
		if req.Burst > maxMgmtRateLimit {
			http.Error(w, "burst too large (max 100000)", http.StatusBadRequest)
			return
		}
		if err := rc.SetRateLimit(req.QPS, req.Burst); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, AckResponse{OK: true, Msg: "rate limit set"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleDNSSEC gets/sets delegated DNSSEC. When enabled, blipd forces DO on
// upstream queries and serves the AD bit only from upstreams marked trusted
// (per-server trust_ad; DoT/DoH default trusted, plain UDP/TCP not). blipd
// does not validate signatures itself.
func (s *Server) handleDNSSEC(w http.ResponseWriter, r *http.Request) {
	dc := s.controllers().DNSSEC
	if dc == nil {
		http.Error(w, "dnssec control not available on this instance", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]interface{}{"enabled": dc.DNSSECEnabled()})
	case http.MethodPut, http.MethodPost:
		var req SetDNSSECRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			log.Printf("blipd: management: bad request body: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		dc.SetDNSSEC(req.Enabled)
		writeJSON(w, AckResponse{OK: true, Msg: "dnssec set"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleACL gets/sets the recursion ACL (CIDRs/IPs allowed to recurse). The
// controller pushes this from the Settings page; an empty list is refused
// without the boot-time open_recursion ack. Entries are validated with the
// shared parser (including the /0 catch-all guard) so a push can never silently restore open recursion.
func (s *Server) handleACL(w http.ResponseWriter, r *http.Request) {
	ac := s.controllers().ACL
	if ac == nil {
		http.Error(w, "acl control not available on this instance", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]interface{}{"networks": ac.AllowedNetworks()})
	case http.MethodPut, http.MethodPost:
		var req SetACLRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			log.Printf("blipd: management: bad request body: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if err := ac.SetAllowedNetworks(req.Networks); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, AckResponse{OK: true, Msg: "acl set"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	def, list := s.store.All()
	out := &ListResponse{Policies: make([]*Policy, 0, len(list))}
	for _, p := range list {
		out.Policies = append(out.Policies, fromFilter(p))
	}
	if def != nil {
		out.Default = fromFilter(def)
	}
	writeJSON(w, out)
}

func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPut, http.MethodPost:
		var req SetPolicyRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			log.Printf("blipd: management: bad request body: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		fp := toFilter(&req.Policy)
		if req.Policy.ID == "default" {
			// The "default" policy replaces the store's fallback, so it applies
			// to clients that match no scoped policy (the settings panel edits
			// this via id "default").
			s.store.SetDefault(fp)
		} else if err := s.store.SetPolicy(fp); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// Policy edits can flip blocked/allowed state: purge responses cached
		// under the previous policy (mirrors the blocklist handler).
		if s.cache != nil {
			s.cache.Purge()
		}
		s.Notify(WatchEvent{Type: "policy", At: time.Now(), Domain: req.Policy.ID})
		writeJSON(w, AckResponse{OK: true, Msg: "policy set"})
	case http.MethodDelete:
		var req DeletePolicyRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			req.ID = r.URL.Query().Get("id")
		} else if req.ID == "" {
			req.ID = r.URL.Query().Get("id")
		}
		if req.ID == "" {
			http.Error(w, "id required", http.StatusBadRequest)
			return
		}
		s.store.RemovePolicy(req.ID)
		// A policy change can flip domains between blocked and allowed, so
		// drop cached responses resolved under the old policy (mirrors the
		// blocklist handler below).
		if s.cache != nil {
			s.cache.Purge()
		}
		writeJSON(w, AckResponse{OK: true, Msg: "policy deleted"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// SetBlocklistCache enables persisting each received blocklist to path, so a
// blipd restart can restore it into RAM instantly. Pass "" to disable.
func (s *Server) SetBlocklistCache(path string) {
	s.mu.Lock()
	s.blocklistCachePath = path
	s.mu.Unlock()
}

// blocklistPushSem caps concurrent blocklist pushes: each decode transiently
// holds the full domain set, so unbounded concurrency OOMs the resolver.
var blocklistPushSem = make(chan struct{}, 2)

// maxPushDomains bounds each pushed list. The controller caps merged lists
// at 5M; refuse anything clearly beyond that instead of building it.
const maxPushDomains = 6_000_000

// maxPushEntryLen bounds one pushed domain: real domains fit in 253 bytes,
// so anything over 1 KiB is abuse, not a list.
const maxPushEntryLen = 1024

var errBlocklistTooLarge = errors.New("blocklist too large")

// decodeBlocklistPush streams a SetBlocklistRequest body, aborting with
// errBlocklistTooLarge as soon as either list exceeds maxPushDomains —
// before the overshoot is ever allocated.
func decodeBlocklistPush(r io.Reader) (SetBlocklistRequest, error) {
	var req SetBlocklistRequest
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return req, errors.New("bad request")
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return req, err
		}
		switch ks, _ := key.(string); ks {
		case "domains", "allowed":
			list, err := decodeBlocklistStrings(dec)
			if err != nil {
				return req, err
			}
			if ks == "domains" {
				req.Domains = list
			} else {
				req.Allowed = list
			}
		default:
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return req, err
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return req, err
	}
	return req, nil
}

func decodeBlocklistStrings(dec *json.Decoder) ([]string, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		// encoding/json decodes null into a nil slice; accept the same so
		// a controller clearing a list (nil slice marshals as null) works.
		return nil, nil
	}
	if tok != json.Delim('[') {
		return nil, errors.New("bad request")
	}
	var out []string
	for dec.More() {
		var s string
		if err := dec.Decode(&s); err != nil {
			return nil, err
		}
		if len(s) > maxPushEntryLen {
			return nil, errors.New("bad request")
		}
		out = append(out, s)
		if len(out) > maxPushDomains {
			return nil, errBlocklistTooLarge
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return out, nil
}

// decodeBlocklistBody unwraps a push body (plain or gzip) under the wire cap,
// then streams it through decodeBlocklistPush.
// ponytail: decompressed cap mirrors the wire cap; domain-count caps bound memory past it.
func decodeBlocklistBody(w http.ResponseWriter, r *http.Request) (SetBlocklistRequest, error) {
	var req SetBlocklistRequest
	limited := http.MaxBytesReader(w, r.Body, 256<<20)
	body := io.Reader(limited)
	if r.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(limited)
		if err != nil {
			return req, errors.New("bad request")
		}
		defer zr.Close()
		body = io.LimitReader(zr, 256<<20)
	}
	return decodeBlocklistPush(body)
}

// handleBlocklist replaces the instance's global blocklist with the given
// domains. It accepts a large payload (multi-million entry lists).
func (s *Server) handleBlocklist(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.blocklist == nil {
		http.Error(w, "blocklist not configured", http.StatusServiceUnavailable)
		return
	}
	// Only two pushes at once: each decode can transiently hold hundreds of
	// MB, and the resolver shares the box with DNS. Extra pushes 429 and
	// the controller retries.
	// ponytail: fixed 2-slot ceiling, queue instead if pushes ever contend.
	select {
	case blocklistPushSem <- struct{}{}:
		defer func() { <-blocklistPushSem }()
	default:
		http.Error(w, "blocklist push already in progress; try again later", http.StatusTooManyRequests)
		return
	}
	// Stream the body instead of decoding it whole: abort as soon as either
	// list exceeds the domain cap, before millions of strings are built.
	// Pushes arrive gzipped (see Client.SetBlocklist); plain is still
	// accepted so mixed-version fleets keep working during rollout.
	req, err := decodeBlocklistBody(w, r)
	if err != nil {
		if errors.Is(err, errBlocklistTooLarge) {
			http.Error(w, "blocklist too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	log.Printf("blipd: set blocklist from %s domains=%d allowed=%d", host, len(req.Domains), len(req.Allowed))
	s.blocklist.FromDomains(req.Domains)
	s.blocklist.SetAllowed(req.Allowed)
	// A new blocklist can flip domains between blocked and allowed, so drop
	// any cached responses that were resolved under the old list.
	if s.cache != nil {
		s.cache.Purge()
	}
	s.mu.RLock()
	cachePath := s.blocklistCachePath
	s.mu.RUnlock()
	if cachePath != "" {
		path := cachePath
		go func() {
			if err := s.blocklist.SaveCache(path); err != nil {
				log.Printf("blipd: blocklist cache: %v", err)
			}
		}()
	}
	writeJSON(w, AckResponse{OK: true, Msg: "blocklist updated"})
}

// handleBlocklistScope reads or replaces the instance's blocklist
// client-group scope. Kept separate from /api/v1/blocklist so changing the
// scope never re-uploads the domain list.
func (s *Server) handleBlocklistScope(w http.ResponseWriter, r *http.Request) {
	sc := s.controllers().BlocklistScope
	if sc == nil {
		http.Error(w, "blocklist scope not available on this instance", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, sc.BlocklistScope())
	case http.MethodPut, http.MethodPost:
		var req SetBlocklistScopeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if err := ValidateBlocklistScope(req.Scope); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := sc.SetBlocklistScope(req.Scope); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, AckResponse{OK: true, Msg: "blocklist scope set"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// RecordsHash returns a stable checksum of a record set so the controller can
// detect drift after a restart (mirroring the blocklist checksum). Records are
// sorted before hashing so the checksum is independent of slice order.
func RecordsHash(records []RecordEntry) uint64 {
	sorted := make([]RecordEntry, len(records))
	copy(sorted, records)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Domain != sorted[j].Domain {
			return sorted[i].Domain < sorted[j].Domain
		}
		if sorted[i].Type != sorted[j].Type {
			return sorted[i].Type < sorted[j].Type
		}
		if sorted[i].Value != sorted[j].Value {
			return sorted[i].Value < sorted[j].Value
		}
		return sorted[i].TTL < sorted[j].TTL
	})
	h := fnv.New64()
	for _, r := range sorted {
		h.Write([]byte(r.Domain))
		h.Write([]byte{0})
		h.Write([]byte(r.Type))
		h.Write([]byte{0})
		h.Write([]byte(r.Value))
		h.Write([]byte{0})
		h.Write(fmt.Appendf(nil, "%d", r.TTL))
		h.Write([]byte{0})
	}
	return h.Sum64()
}

// handleRecords manages the instance's local DNS records (A/AAAA/CNAME) that are
// answered directly instead of being forwarded upstream.
func (s *Server) handleRecords(w http.ResponseWriter, r *http.Request) {
	rc := s.controllers().Records
	if rc == nil {
		http.Error(w, "records not available on this instance", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet:
		recs, err := rc.GetRecords()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, RecordsResponse{Records: recs})
	case http.MethodPut, http.MethodPost:
		var req SetRecordsRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			log.Printf("blipd: management: bad request body: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if err := rc.SetRecords(req.Records); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, AckResponse{OK: true, Msg: "records set"})
	case http.MethodDelete:
		if err := rc.SetRecords(nil); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, AckResponse{OK: true, Msg: "records cleared"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleClientGroups manages the instance's client groups: named source-CIDR
// sets whose members get their own local DNS records (split-horizon views).
func (s *Server) handleClientGroups(w http.ResponseWriter, r *http.Request) {
	gc := s.controllers().Groups
	if gc == nil {
		http.Error(w, "client groups not available on this instance", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet:
		groups, err := gc.GetClientGroups()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if groups == nil {
			groups = []ClientGroup{}
		}
		writeJSON(w, ClientGroupsResponse{Groups: groups})
	case http.MethodPut, http.MethodPost:
		var req SetClientGroupsRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			log.Printf("blipd: management: bad request body: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		// Validate the whole push first: one bad group must not leave the
		// instance half-configured.
		if err := ValidateClientGroups(req.Groups); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := gc.SetClientGroups(req.Groups); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, AckResponse{OK: true, Msg: "client groups set"})
	case http.MethodDelete:
		if err := gc.SetClientGroups(nil); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, AckResponse{OK: true, Msg: "client groups cleared"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleHAStatus(w http.ResponseWriter, r *http.Request) {
	ctrl := s.controllers().HA
	if ctrl == nil {
		http.Error(w, "high availability is not available", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, ctrl.HAStatus())
}

func (s *Server) handleHAConfig(w http.ResponseWriter, r *http.Request) {
	ctrl := s.controllers().HA
	if ctrl == nil {
		http.Error(w, "high availability is not available", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var cfg HAConfig
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&cfg); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := ctrl.SetHAConfig(cfg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, AckResponse{OK: true, Msg: "high availability configuration saved"})
}

func (s *Server) handleHAValidate(w http.ResponseWriter, r *http.Request) {
	ctrl := s.controllers().HA
	if ctrl == nil {
		http.Error(w, "high availability is not available", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := ctrl.ValidateHA(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, AckResponse{OK: true, Msg: "high availability configuration is valid"})
}

func (s *Server) handleHAApply(w http.ResponseWriter, r *http.Request) {
	ctrl := s.controllers().HA
	if ctrl == nil {
		http.Error(w, "high availability is not available", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := ctrl.ApplyHA(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, AckResponse{OK: true, Msg: "high availability applied"})
}

func (s *Server) handleHADisable(w http.ResponseWriter, r *http.Request) {
	ctrl := s.controllers().HA
	if ctrl == nil {
		http.Error(w, "high availability is not available", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := ctrl.DisableHA(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, AckResponse{OK: true, Msg: "high availability disabled"})
}

func (s *Server) handleUpdate(w http.ResponseWriter, r *http.Request) {
	ctrl := s.controllers().Update
	if ctrl == nil {
		http.Error(w, "remote update is not available", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, ctrl.UpdateStatus())
	case http.MethodPost:
		channel := r.URL.Query().Get("channel")
		if !ValidUpdateChannel(channel) {
			http.Error(w, "channel must be stable or dev", http.StatusBadRequest)
			return
		}
		log.Printf("blipd: audit: update started channel=%q from %s", channel, adoptIP(r))
		if err := ctrl.StartUpdate(channel); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		writeJSON(w, AckResponse{OK: true, Msg: "update started"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleRestart restarts this node's blipd service. The response is written
// first: systemd continues the restart job even when this process is killed
// mid-flight by its own cgroup teardown (same pattern as the updater's final
// restart).
func (s *Server) handleRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// 30s cooldown: a stolen token or retry loop must not reboot-loop the
	// node into a DNS outage. CompareAndSwap so N concurrent requests elect
	// exactly one winner instead of all observing last == 0.
	for {
		last := s.lastRestart.Load()
		now := time.Now()
		if last != 0 && now.Sub(time.Unix(0, last)) < 30*time.Second {
			http.Error(w, "restart too soon; try again later", http.StatusTooManyRequests)
			return
		}
		if s.lastRestart.CompareAndSwap(last, now.UnixNano()) {
			break
		}
		// Lost the race: the winner's timestamp is now visible, so the
		// re-check above will 429. No unbounded spin (one extra lap).
	}
	log.Printf("blipd: audit: restart requested from %s", adoptIP(r))
	writeJSON(w, AckResponse{OK: true, Msg: "restarting blipd"})
	go func() {
		_ = exec.Command("sudo", "-n", "/usr/bin/systemctl", "restart", "blipd.service").Run()
	}()
}

// sseWriteTimeout bounds each /api/v1/watch SSE write (F-11): a
// zero-window reader trips this instead of stalling the stream writer
// forever. The 30-minute stream cap still bounds total lifetime.
const sseWriteTimeout = 10 * time.Second

func (s *Server) handleWatch(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	// SSE must outlive the API server's absolute ReadTimeout (10 minutes):
	// the read deadline fires the connection's background read, whose
	// timeout cancels this request's context. That made every watch stream
	// die at exactly 10:00 and the controller reconnect on a timer, losing
	// whatever events fell in the gap. Only the read deadline is cleared:
	// writes keep a per-write deadline (F-11) so a slow reader drops the
	// stream instead of stalling inside Flush forever.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	ch := make(chan WatchEvent, 4096)
	s.watchMu.Lock()
	// Cap concurrent watchers so one client cannot exhaust fds/memory with
	// thousands of SSE streams.
	if len(s.watchers) >= 100 {
		s.watchMu.Unlock()
		http.Error(w, "too many watchers", http.StatusTooManyRequests)
		return
	}
	s.watchers[ch] = struct{}{}
	s.watchCount.Store(int64(len(s.watchers)))
	s.watchMu.Unlock()
	log.Printf("blipd: watch open")
	defer func() {
		s.watchMu.Lock()
		delete(s.watchers, ch)
		s.watchCount.Store(int64(len(s.watchers)))
		s.watchMu.Unlock()
		close(ch)
		log.Printf("blipd: watch close")
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	// Bound the stream lifetime so stalled readers cannot pin goroutines,
	// channels and fds forever; the controller reconnects (with backoff),
	// so a clean close is just a reconnect.
	// ponytail: fixed 30m ceiling, configurable max age if operators need it.
	streamMax := time.NewTimer(30 * time.Minute)
	defer streamMax.Stop()
	// writeEvent bounds each SSE write (F-11): a zero-window reader trips the
	// deadline instead of pinning this goroutine, its 4k-event channel and
	// fd until the 30-minute stream cap below.
	writeEvent := func(e WatchEvent) error {
		_ = rc.SetWriteDeadline(time.Now().Add(sseWriteTimeout))
		if err := writeSSEEvent(w, e); err != nil {
			return err
		}
		flusher.Flush()
		return nil
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case <-streamMax.C:
			return
		case e := <-ch:
			if err := writeEvent(e); err != nil {
				return
			}
		case <-ticker.C:
			// Keepalive: a lightweight stats ping so the controller can
			// detect liveness on the live event stream.
			st := &StatsResponse{}
			if s.stats != nil {
				st = s.stats.Stats()
				st.UpstreamServers = nil
				st.UpstreamRoutes = nil
			}
			if err := writeEvent(WatchEvent{Type: "stats", At: time.Now(), Stats: st}); err != nil {
				return
			}
		}
	}
}

// ---- adoption handshake ----

func (s *Server) handleAdoptStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.adoptMu.Lock()
	adopted := s.adopted
	inst := s.instanceID
	ver := s.version
	s.adoptMu.Unlock()
	// The adopt/status endpoint is unauthenticated. instance_id and version are
	// useful reconnaissance for an attacker (instance fingerprinting, CVE
	// matching), and the controller only needs the `adopted` boolean here — so
	// they are masked unless the caller proves it is the operator (valid bearer
	// token). Operators can read the real values through any authenticated
	// management endpoint.
	if !s.authenticated(r) {
		inst = ""
		ver = ""
	}
	writeJSON(w, AdoptStatus{Adopted: adopted, InstanceID: inst, Version: ver})
}

// authenticated reports whether the request carries the instance's management
// bearer token (i.e. the operator, not a casual visitor).
func (s *Server) authenticated(r *http.Request) bool {
	tok := s.currentToken()
	if tok == "" {
		return false
	}
	return checkToken(r.Header.Get("Authorization"), tok)
}

func (s *Server) currentToken() string {
	s.tokenMu.RLock()
	defer s.tokenMu.RUnlock()
	return s.token
}

func (s *Server) handleAdopt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req AdoptRequest
	// Early adopted check without holding adoptMu across the body read: a
	// slow unauthenticated POST must not stall management auth (which also
	// reads adoptMu to check the controller pin). The body is a few dozen
	// bytes; reject a lying Content-Length up front and bound the read in
	// time so trickled bodies cannot pin a goroutine + fd for the server's
	// 10-minute ReadTimeout.
	s.adoptMu.Lock()
	adopted := s.adopted
	s.adoptMu.Unlock()
	if adopted {
		writeJSON(w, AdoptResponse{Adopted: true, Message: "already adopted"})
		return
	}
	if r.ContentLength > 2<<20 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(15 * time.Second))
	// Bound the body like every other management endpoint so a giant payload
	// cannot be slurped (the claim code itself is a few dozen bytes).
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// Re-check under the lock: another request may have adopted (or reset)
	// while this body was being read.
	s.adoptMu.Lock()
	defer s.adoptMu.Unlock()
	if s.adopted {
		writeJSON(w, AdoptResponse{Adopted: true, Message: "already adopted"})
		return
	}
	if s.adoptFails == nil {
		s.adoptFails = make(map[string]*adoptFail)
	}
	sweepAuthFailsLocked(s.adoptFails)
	src := adoptIP(r)
	if f := s.adoptFails[src]; f != nil && time.Now().Before(f.until) {
		http.Error(w, "too many attempts; try again later", http.StatusTooManyRequests)
		return
	}
	codeMatches := req.Code != "" && checkClaimCode(req.Code, s.claimCode)
	if codeMatches && s.claimExpiredLocked() {
		// The caller holds a stale bundle. Rotate and point at the fresh code
		// instead of silently rejecting: an expired code with no regeneration
		// path would leave a tokenless instance unadoptable until restart.
		// Only a caller that already knows the code reaches this, so it is not
		// a rotation DoS.
		s.genClaim()
		path := s.adoptCodePathLocked()
		if err := s.writeAdoptCodeFileLocked(path); err != nil {
			log.Printf("blipd: adopt-code file: %v", err)
		}
		writeJSON(w, AdoptResponse{Adopted: false, Message: "code expired; a new code was written to " + path})
		return
	}
	if !codeMatches {
		if len(s.adoptFails) >= maxAuthFailEntries {
			sweepAuthFailsLocked(s.adoptFails)
			if len(s.adoptFails) >= maxAuthFailEntries {
				evictOldestAuthFailLocked(s.adoptFails)
			}
		}
		f := s.adoptFails[src]
		if f == nil {
			f = &adoptFail{}
			s.adoptFails[src] = f
		}
		f.count++
		f.seen = time.Now()
		if f.count >= 5 {
			f.until = time.Now().Add(5 * time.Minute)
			f.count = 0
		}
		writeJSON(w, AdoptResponse{Adopted: false, Message: "invalid code"})
		return
	}
	s.adopted = true
	s.claimCode = ""  // one-time: invalidate immediately
	s.adoptedBy = src // pin the management API to the adopting controller
	s.persistAdopted(true)
	// A successful adopt proves the peer is the legitimate controller, so
	// clear any brute-force failure state for it: pre-adopt tokenless polls
	// would otherwise 429 for up to 5 minutes after adoption succeeds.
	// authMu nests inside adoptMu here; no reverse path exists (auth()
	// touches authMu only).
	s.authMu.Lock()
	if s.authFails != nil {
		delete(s.authFails, src)
	}
	s.authMu.Unlock()
	// Locked variant: this handler already holds adoptMu (AdoptCodePath
	// would self-deadlock here and hang the adopt call until client timeout).
	ClearAdoptCodeFile(s.adoptCodePathLocked())
	log.Printf("blipd: instance adopted via claim code")
	writeJSON(w, AdoptResponse{Adopted: true, Token: s.currentToken()})
}

func (s *Server) handleAdoptReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.adoptMu.Lock()
	s.adopted = false
	s.adoptedBy = "" // unpin: the next adoption pins the new controller
	s.adoptFails = make(map[string]*adoptFail)
	s.persistAdopted(false)
	s.genClaim()
	s.adoptMu.Unlock()
	// Rewrite the 0600 code file here (not in the TCP-only adoptAudit
	// wrapper) so resets over the local Unix socket also leave a readable
	// code behind. adoptAudit's rewrite stays as an idempotent best-effort.
	if err := s.WriteAdoptCodeFile(""); err != nil {
		log.Printf("blipd: adopt reset: cannot write code file: %v", err)
	}
	writeJSON(w, AckResponse{OK: true, Msg: "reset; new adoption code generated"})
}

// adoptFail is one source IP's bad-guess state for the claim-code handshake
// (and, via the same shape, for bearer-token guesses on the management API).
type adoptFail struct {
	count int
	until time.Time
	// seen is the last failure time. Unlocked counters expire authFailWindow
	// after it (sliding window, mirroring the controller login limiter) so
	// stale guesses age out instead of accumulating forever.
	seen time.Time
}

// maxAuthFailEntries bounds the brute-force tables so rotating source IPs
// cannot grow them without bound. Expired entries are swept first, then the
// least-recently-used entry is evicted.
const maxAuthFailEntries = 10000

// authFailWindow is the sliding window after which an unlocked (never locked)
// failure counter expires. It mirrors the controller login limiter's
// loginLockWindow so a slow trickle of guesses cannot build up indefinitely.
const authFailWindow = 5 * time.Minute

// maxMgmtRateLimit caps QPS/burst accepted by /api/v1/ratelimit. Anything
// above is a typo or abuse (it would effectively disable the limiter).
const maxMgmtRateLimit = 100_000

// sweepAuthFailsLocked drops expired locks and stale unlocked counters.
// Caller holds authMu or adoptMu.
func sweepAuthFailsLocked(m map[string]*adoptFail) {
	if len(m) == 0 {
		return
	}
	now := time.Now()
	for k, f := range m {
		if f == nil {
			delete(m, k)
			continue
		}
		if !f.until.IsZero() {
			// Locked: drop only once the lock itself expired.
			if now.After(f.until) {
				delete(m, k)
			}
			continue
		}
		// Unlocked counter: expire after a sliding window with no new
		// failures (mirrors the login limiter's window).
		if f.seen.IsZero() || now.Sub(f.seen) > authFailWindow {
			delete(m, k)
		}
	}
}

// evictOldestAuthFailLocked removes the least-recently-used entry so the
// brute-force tables stay bounded under rotating-IP attacks. Entries without
// an active lock are preferred victims; an active lock is evicted only when
// the whole table is locked. Caller holds authMu or adoptMu.
func evictOldestAuthFailLocked(m map[string]*adoptFail) {
	now := time.Now()
	victim := ""
	var oldest time.Time
	for pass := 0; pass < 2 && victim == ""; pass++ {
		first := true
		for k, f := range m {
			if f == nil {
				victim = k
				break
			}
			if pass == 0 && !f.until.IsZero() && now.Before(f.until) {
				continue // active lock: only a second-pass victim
			}
			if first || f.seen.Before(oldest) {
				victim, oldest, first = k, f.seen, false
			}
		}
	}
	if victim != "" {
		delete(m, victim)
	}
}

// isLoopbackAddr reports whether host is a loopback IP. Unparseable input
// is not loopback (fail-closed: strangers get the limiter and the pin).
func isLoopbackAddr(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// adoptIP keys guess tracking on the immediate peer, not X-Forwarded-For
// (spoofable) — same reason the controller's login limiter ignores it.
func adoptIP(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

// MustJSON renders v for SSE streams; encoding/json never fails on the
// protocol structs passed here. Pooled buffer avoids a bytes->string->wire
// double copy per event.
var mustJSONPool = sync.Pool{New: func() any { return new(bytes.Buffer) }}

func MustJSON(v interface{}) string {
	buf := mustJSONPool.Get().(*bytes.Buffer)
	buf.Reset()
	_ = json.NewEncoder(buf).Encode(v)
	// Encoder appends a trailing newline; strip it for SSE data: framing.
	b := buf.Bytes()
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	s := string(b)
	buf.Reset()
	mustJSONPool.Put(buf)
	return s
}

// writeSSEEvent writes one SSE data frame without the MustJSON string copy.
// It reports the first write error so stalled readers close the stream
// instead of parking in Flush() forever.
func writeSSEEvent(w io.Writer, v interface{}) error {
	buf := mustJSONPool.Get().(*bytes.Buffer)
	buf.Reset()
	_ = json.NewEncoder(buf).Encode(v)
	b := buf.Bytes()
	if _, err := w.Write([]byte("data: ")); err != nil {
		buf.Reset()
		mustJSONPool.Put(buf)
		return err
	}
	if _, err := w.Write(b); err != nil {
		buf.Reset()
		mustJSONPool.Put(buf)
		return err
	}
	_, err := w.Write([]byte("\n"))
	buf.Reset()
	mustJSONPool.Put(buf)
	return err
}

func fromFilter(p *filter.Policy) *Policy {
	return &Policy{
		ID:          p.ID,
		Networks:    p.Networks,
		Clients:     p.Clients,
		Allow:       p.Allow,
		Block:       p.Block,
		BlockAction: string(p.BlockAction),
		Log:         p.Log,
		Upstream:    p.Upstream,
	}
}

func toFilter(p *Policy) *filter.Policy {
	return &filter.Policy{
		ID:          p.ID,
		Networks:    p.Networks,
		Clients:     p.Clients,
		Allow:       p.Allow,
		Block:       p.Block,
		BlockAction: filter.BlockAction(p.BlockAction),
		Log:         p.Log,
		Upstream:    p.Upstream,
	}
}

// genClaimCode returns a 16-char grouped (8-8) claim code from an
// unambiguous 32-symbol alphabet (~80 bits of entropy). It is one-time use
// and rate-limited, so 40 bits was already adequate in practice; the wider
// alphabet space is defense-in-depth against offline brute force if a code
// leaks (e.g. via logs).
func genClaimCode() string {
	const alpha = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("secure claim-code generation failed: %v", err))
	}
	for i := range b {
		b[i] = alpha[int(b[i])%len(alpha)]
	}
	return string(b[:8]) + "-" + string(b[8:])
}

// genToken returns a 32-byte hex token.
func genToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("secure token generation failed: %v", err))
	}
	return fmt.Sprintf("%x", b)
}
