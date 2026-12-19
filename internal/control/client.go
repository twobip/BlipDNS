package control

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/twobip/BlipDNS/internal/upstream"
)

// Client is the controller-side client that connects to a managed blipd
// instance's management API.
type Client struct {
	base  string
	token string
	http  *http.Client
	// slow reuses one Transport for large blocklist uploads (tens of MB) with
	// a per-request deadline instead of minting a Transport per push.
	slow *http.Client
	// watch reuses one Transport across SSE reconnects (the old code built a
	// fresh Transport per Watch call, churning pools on every 1s reconnect).
	watch *http.Client
}

// newTransport returns the tuned *http.Transport used by all control clients.
// blipd's management API is cleartext HTTP (the controller connects over
// http://host:8443/8444), so HTTP/2 is not negotiated here — ForceAttemptHTTP2
// would be a no-op on http:// URLs without an h2c upgrade handler on the server.
// Dial-time IP pinning (shared with the upstream path) stops DNS-rebinding
// theft of the bearer: an instance hostname that flips to link-local/metadata
// space after validation is refused before the token is sent.
func newTransport(disableCompression bool) *http.Transport {
	return &http.Transport{
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     90 * time.Second,
		DisableCompression:  disableCompression,
		DialContext:         upstream.ValidatingDialContext(10 * time.Second),
	}
}

// noRedirect keeps the admin bearer token off other origins: the management
// API never redirects, so any 3xx is surfaced to the caller instead of
// followed (a following client would resend Authorization to the target).
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// NewClient creates a controller client for baseURL (e.g.
// http://host:8444) guarded by token. An https:// baseURL uses TLS with the
// system roots; use NewClientWithTLS/SetTLSConfig for self-signed certs.
func NewClient(baseURL, token string) *Client {
	return &Client{
		base:  baseURL,
		token: token,
		http: &http.Client{
			Timeout:       10 * time.Second,
			Transport:     newTransport(false),
			CheckRedirect: noRedirect,
		},
		slow: &http.Client{
			Transport:     newTransport(true), // blocklist payloads are already large; no point negotiating gzip
			CheckRedirect: noRedirect,
		},
		watch: &http.Client{
			Transport:     newTransport(false),
			CheckRedirect: noRedirect,
		},
	}
}

// NewClientWithTLS is NewClient with a custom TLS config for https:// base
// URLs — e.g. a RootCAs pool trusting blipd's self-signed management cert,
// or InsecureSkipVerify for lab networks. A nil config means the system
// roots. Plain http:// use is unaffected.
func NewClientWithTLS(baseURL, token string, tlsConf *tls.Config) *Client {
	c := NewClient(baseURL, token)
	c.SetTLSConfig(tlsConf)
	return c
}

// SetTLSConfig installs cfg as the TLS config on every transport (nil restores
// the default: system roots). Existing http:// loopback use is unaffected.
// Each transport gets its own clone so a later mutation of one
// TLSClientConfig never aliases the others.
func (c *Client) SetTLSConfig(cfg *tls.Config) {
	if c == nil {
		return
	}
	for _, hc := range []*http.Client{c.http, c.slow, c.watch} {
		if hc == nil {
			continue
		}
		if tr, ok := hc.Transport.(*http.Transport); ok {
			if cfg == nil {
				tr.TLSClientConfig = nil
			} else {
				tr.TLSClientConfig = cfg.Clone()
			}
		}
	}
}

// NewClientUnix creates a client that talks to a local blipd over its Unix
// socket (see Server.LocalHandler). The socket's filesystem permissions are
// the auth boundary, so token may be empty; when set it is still sent (and
// ignored by the local handler).
func NewClientUnix(socketPath, token string) *Client {
	c := NewClient("http://localhost", token)
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socketPath)
	}
	for _, hc := range []*http.Client{c.http, c.slow, c.watch} {
		if tr, ok := hc.Transport.(*http.Transport); ok {
			tr.DialContext = dial
		}
	}
	return c
}

// CloseIdleConnections drains pooled keepalives (fleet re-adopt path).
func (c *Client) CloseIdleConnections() {
	if c == nil {
		return
	}
	if c.http != nil {
		c.http.CloseIdleConnections()
	}
	if c.slow != nil {
		c.slow.CloseIdleConnections()
	}
	if c.watch != nil {
		c.watch.CloseIdleConnections()
	}
}

// StatusError is a non-2xx management API response. Callers that need to
// branch on the status (e.g. a 404 means this blipd build does not implement
// an endpoint) can use errors.As instead of matching the formatted message.
type StatusError struct {
	Method string
	Path   string
	Status int
	Body   string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("control: %s %s -> %d: %s", e.Method, e.Path, e.Status, e.Body)
}

func (c *Client) do(ctx context.Context, method, path string, body, out interface{}) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return &StatusError{Method: method, Path: path, Status: resp.StatusCode, Body: string(b)}
	}
	if out != nil {
		// Cap successful responses so a compromised/malicious instance
		// cannot OOM the controller with a multi-GB body. Legitimate
		// payloads (policies, stats with upstream tables, records) are
		// kilobytes; 8 MiB leaves wide headroom while bounding allocation.
		// A body larger than the cap fails the decode (truncated JSON)
		// instead of growing the heap.
		return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out)
	}
	return nil
}

func (c *Client) Health(ctx context.Context) (*HealthResponse, error) {
	var h HealthResponse
	if err := c.do(ctx, http.MethodGet, "/api/v1/health", nil, &h); err != nil {
		return nil, err
	}
	return &h, nil
}

func (c *Client) Stats(ctx context.Context) (*StatsResponse, error) {
	var s StatsResponse
	if err := c.do(ctx, http.MethodGet, "/api/v1/stats", nil, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func (c *Client) ListPolicies(ctx context.Context) (*ListResponse, error) {
	var l ListResponse
	if err := c.do(ctx, http.MethodGet, "/api/v1/policies", nil, &l); err != nil {
		return nil, err
	}
	return &l, nil
}

func (c *Client) SetPolicy(ctx context.Context, p *Policy) error {
	req := SetPolicyRequest{Policy: *p}
	return c.do(ctx, http.MethodPut, "/api/v1/policy", &req, nil)
}

// EncodeBlocklistPayload marshals + gzips a blocklist push body once so fleet
// fan-out shares both across instances (N nodes = 1 marshal + 1 gzip).
// Domain JSON compresses ~4-5x.
func EncodeBlocklistPayload(domains, allowed []string) (plain, gzipped []byte, err error) {
	plain, err = json.Marshal(SetBlocklistRequest{Domains: domains, Allowed: allowed})
	if err != nil {
		return nil, nil, err
	}
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(plain); err != nil {
		w.Close()
		return nil, nil, err
	}
	if err := w.Close(); err != nil {
		return nil, nil, err
	}
	return plain, buf.Bytes(), nil
}

// SetBlocklist replaces the instance's global blocklist and its whitelist.
// Large lists (e.g. oisd.big, ~2M domains) produce payloads of tens of MB, so
// this uses a much longer timeout than the default client. The shared slow
// client (one Transport) is reused with a per-request deadline. The body goes
// gzipped, with a plain fallback for pre-gzip blipds during rollout.
func (c *Client) SetBlocklist(ctx context.Context, domains, allowed []string) error {
	plain, gzipped, err := EncodeBlocklistPayload(domains, allowed)
	if err != nil {
		return err
	}
	return c.SetBlocklistPayload(ctx, plain, gzipped)
}

// SetBlocklistScope replaces the instance's blocklist client-group scope
// without re-uploading the blocklist domains.
func (c *Client) SetBlocklistScope(ctx context.Context, scope BlocklistScope) error {
	return c.do(ctx, http.MethodPut, "/api/v1/blocklist/scope", &SetBlocklistScopeRequest{Scope: scope}, nil)
}

// SetBlocklistPayload sends a pre-encoded payload (see EncodeBlocklistPayload)
// so fan-out marshals once; gzipped first, plain retried once on a 400
// (a well-formed gzipped push 400s only on a pre-gzip blipd, or on a
// genuinely invalid entry which the plain retry surfaces as-is).
func (c *Client) SetBlocklistPayload(ctx context.Context, plain, gzipped []byte) error {
	if len(gzipped) > 0 {
		status, err := c.putBlocklistBody(ctx, gzipped, true)
		if err == nil {
			return nil
		}
		if status != http.StatusBadRequest {
			return err
		}
	}
	_, err := c.putBlocklistBody(ctx, plain, false)
	return err
}

func (c *Client) putBlocklistBody(ctx context.Context, body []byte, gzipped bool) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPut, c.base+"/api/v1/blocklist", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.token)
	httpReq.Header.Set("Content-Type", "application/json")
	if gzipped {
		httpReq.Header.Set("Content-Encoding", "gzip")
	}

	resp, err := c.slow.Do(httpReq)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return resp.StatusCode, fmt.Errorf("control: set blocklist -> %d: %s", resp.StatusCode, string(b))
	}
	return resp.StatusCode, nil
}

func (c *Client) DeletePolicy(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/policy?id="+url.QueryEscape(id), nil, nil)
}

// SetDoHHTTPAddr toggles the instance's optional plain-HTTP DoH listener. An
// empty addr disables the listener; a non-empty host:port starts it.
func (c *Client) SetDoHHTTPAddr(ctx context.Context, addr string) error {
	return c.do(ctx, http.MethodPut, "/api/v1/doh", &SetDoHRequest{HTTPAddr: addr}, nil)
}

// SetRateLimit configures the instance's per-client DNS rate limit (QPS). A qps
// of 0 disables rate limiting.
func (c *Client) SetRateLimit(ctx context.Context, qps, burst int) error {
	return c.do(ctx, http.MethodPut, "/api/v1/ratelimit", &SetRateLimitRequest{QPS: qps, Burst: burst}, nil)
}

// SetDNSSEC enables or disables delegated DNSSEC on the instance. Validation
// is performed by the upstreams marked trust_ad, not by blipd itself.
func (c *Client) SetDNSSEC(ctx context.Context, enabled bool) error {
	return c.do(ctx, http.MethodPut, "/api/v1/dnssec", &SetDNSSECRequest{Enabled: enabled}, nil)
}

// SetAllowedNetworks replaces the instance's recursion ACL (CIDRs/IPs
// allowed to recurse). An empty list opens recursion. Invalid entries and
// catch-all /0 CIDRs are rejected server-side.
func (c *Client) SetAllowedNetworks(ctx context.Context, networks []string) error {
	return c.do(ctx, http.MethodPut, "/api/v1/acl", &SetACLRequest{Networks: networks}, nil)
}

// SetCacheConfig tunes the instance's response cache size: the max cached
// responses (0 = bounded default).
func (c *Client) SetCacheConfig(ctx context.Context, size int) error {
	return c.do(ctx, http.MethodPut, "/api/v1/cache", &SetCacheRequest{Size: size}, nil)
}

// SetUpstream replaces the instance's upstream pool, conditional-forwarding
// routes, and bootstrap DNS servers. Passing nil/empty for all three reverts
// the instance to its local (config-file) upstream.
func (c *Client) SetUpstream(ctx context.Context, servers []upstream.UpstreamServer, routes []upstream.UpstreamRoute, bootstrap []upstream.UpstreamServer) error {
	return c.do(ctx, http.MethodPut, "/api/v1/upstream", &SetUpstreamRequest{Servers: servers, Routes: routes, Bootstrap: bootstrap}, nil)
}

// PurgeCache drops every cached response on the instance and returns how many
// entries were removed.
func (c *Client) PurgeCache(ctx context.Context) (int, error) {
	var out PurgeCacheResponse
	if err := c.do(ctx, http.MethodPost, "/api/v1/cache/purge", nil, &out); err != nil {
		return 0, err
	}
	return out.Purged, nil
}

// Logs fetches the instance's process-log tail, oldest first.
func (c *Client) Logs(ctx context.Context, limit int) (*LogsResponse, error) {
	if limit <= 0 {
		limit = 200
	}
	var out LogsResponse
	if err := c.do(ctx, http.MethodGet, fmt.Sprintf("/api/v1/logs?limit=%d", limit), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AdoptStatus fetches the instance's adoption state (unauthenticated).
func (c *Client) AdoptStatus(ctx context.Context) (*AdoptStatus, error) {
	var st AdoptStatus
	if err := c.do(ctx, http.MethodGet, "/api/v1/adopt/status", nil, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// Adopt presents a one-time claim code; on success it returns the real admin
// token so the controller can store it and never need manual copy/paste.
func (c *Client) Adopt(ctx context.Context, code string) (*AdoptResponse, error) {
	var resp AdoptResponse
	if err := c.do(ctx, http.MethodPost, "/api/v1/adopt", &AdoptRequest{Code: code}, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ResetAdoption resets the instance's adoption handshake (requires the
// instance's current admin token).
func (c *Client) ResetAdoption(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/api/v1/adopt/reset", nil, nil)
}

// GetRecords returns the instance's current local DNS records.
func (c *Client) GetRecords(ctx context.Context) ([]RecordEntry, error) {
	var out RecordsResponse
	if err := c.do(ctx, http.MethodGet, "/api/v1/records", nil, &out); err != nil {
		return nil, err
	}
	return out.Records, nil
}

// SetRecords replaces the instance's local DNS records. An empty slice clears
// all local records.
func (c *Client) SetRecords(ctx context.Context, records []RecordEntry) error {
	return c.do(ctx, http.MethodPut, "/api/v1/records", &SetRecordsRequest{Records: records}, nil)
}

// GetClientGroups returns the instance's client groups and their records.
func (c *Client) GetClientGroups(ctx context.Context) ([]ClientGroup, error) {
	var out ClientGroupsResponse
	if err := c.do(ctx, http.MethodGet, "/api/v1/clientgroups", nil, &out); err != nil {
		return nil, err
	}
	return out.Groups, nil
}

// SetClientGroups replaces the instance's client groups. An empty slice clears
// them, so every client uses the fleet-wide records.
func (c *Client) SetClientGroups(ctx context.Context, groups []ClientGroup) error {
	return c.do(ctx, http.MethodPut, "/api/v1/clientgroups", &SetClientGroupsRequest{Groups: groups}, nil)
}

// HAStatus returns the local keepalived/VRRP status.
func (c *Client) HAStatus(ctx context.Context) (*HAStatus, error) {
	var out HAStatus
	if err := c.do(ctx, http.MethodGet, "/api/v1/ha/status", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SetHAConfig writes the structured keepalived configuration without enabling
// the service.
func (c *Client) SetHAConfig(ctx context.Context, cfg HAConfig) error {
	return c.do(ctx, http.MethodPut, "/api/v1/ha", &cfg, nil)
}

func (c *Client) ValidateHA(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/api/v1/ha/validate", nil, nil)
}

func (c *Client) ApplyHA(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/api/v1/ha/apply", nil, nil)
}

func (c *Client) DisableHA(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/api/v1/ha/disable", nil, nil)
}

// Restart asks the node to restart its blipd service (root helper via sudo).
func (c *Client) Restart(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/api/v1/restart", nil, nil)
}

// StartUpdate starts the managed node's asynchronous self-update.
func (c *Client) StartUpdate(ctx context.Context, channel string) error {
	return c.do(ctx, http.MethodPost, "/api/v1/update?channel="+url.QueryEscape(channel), nil, nil)
}

// UpdateStatus returns the managed node's current update state.
func (c *Client) UpdateStatus(ctx context.Context) (*UpdateStatus, error) {
	var out UpdateStatus
	if err := c.do(ctx, http.MethodGet, "/api/v1/update", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Watch opens the SSE stream and invokes fn for each event until ctx is
// cancelled. It deliberately uses a client without an overall timeout: the
// stream is long-lived and an absolute deadline would kill it (and silently
// lose events) every few seconds. Cancellation is handled via ctx; blipd
// sends periodic stats keepalives to keep the connection healthy. The shared
// watch client reuses one Transport across reconnects.
func (c *Client) Watch(ctx context.Context, fn func(WatchEvent)) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/v1/watch", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.watch.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("control: watch -> %d: %s", resp.StatusCode, string(b))
	}
	sc := bufio.NewScanner(resp.Body)
	// 8 MiB: a DNS answer is bounded by 64 KiB on the wire, and its JSON form
	// (rr.String escaping + JSON escaping) measured ~5x, so ~330 KiB is the
	// ceiling today. The old 1 MiB cap was a silent stream killer whenever
	// that ceiling moved; the buffer is allocated lazily, so the larger max
	// costs nothing until a line needs it.
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if len(line) < 6 || line[:5] != "data:" {
			continue
		}
		var e WatchEvent
		if err := json.Unmarshal([]byte(line[5:]), &e); err != nil {
			continue
		}
		fn(e)
	}
	return sc.Err()
}
