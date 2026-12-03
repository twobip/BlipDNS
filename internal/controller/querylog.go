package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/twobip/BlipDNS/internal/control"
	_ "modernc.org/sqlite"
)

// QueryLogStore provides persistent storage for query log events
type QueryLogStore struct {
	db        *sql.DB
	buf       chan QueryLogEntry // async batch buffer for high-frequency events
	stop      chan struct{}
	wg        sync.WaitGroup
	dropped   atomic.Uint64 // entries dropped because the buffer was full
	retention atomic.Int64  // how long query_log entries are kept (time.Duration)
	// writeWarnAt/writeWarnCount rate-cap the write-failure log: a full disk
	// fails every batch, and one line a minute is a signal while one per batch
	// is a flood.
	writeWarnAt    time.Time
	writeWarnCount int
	writeWarnMu    sync.Mutex
	// errIDs coalesces repeated upstream failures into one row: a dead
	// upstream at a few hundred QPS would otherwise insert a row per failed
	// query and make the errors page scan millions of them. Capped so a flood
	// of distinct domains cannot grow this map without bound.
	errMu  sync.Mutex
	errIDs map[upstreamErrKey]int64
	// hasCacheStatsIndex reports whether idx_query_log_cache_stats exists, so
	// CacheStats can pin it. Set at init; cleared if the index vanishes while
	// running (see CacheStats).
	hasCacheStatsIndex atomic.Bool
}

// batch limits for the async writer: flushes when a batch fills or the
// interval elapses, whichever comes first.
const (
	batchMax      = 500
	batchInterval = 100 * time.Millisecond
	// maxAnswersJSON caps the per-event answers JSON stored in SQLite so a
	// single huge response (e.g. a large TXT set) cannot bloat the DB or
	// stall the batch writer. Entries exceeding it are truncated from the
	// tail before enqueue/insert.
	maxAnswersJSON = 16 * 1024
	// maxTrackedUpstreamErrors bounds the in-memory coalescing table (one
	// entry per distinct instance+domain+message). Past it, new keys fall
	// back to one row per event rather than growing the map.
	maxTrackedUpstreamErrors = 4096
)

// defaultQueryLogRetention is how long query log entries are kept unless the
// operator picks a different retention in the controller settings. 7 days
// keeps a useful history window without unbounded growth, and limits how long
// client-identifying query history is retained (privacy by default; longer
// windows are opt-in via the controller settings).
const defaultQueryLogRetention = 168 * time.Hour

// QueryLogEntry represents a single DNS query event
// (answers reuse control.Answer: identical JSON, single type).
type QueryLogEntry struct {
	ID        int64     `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Instance  string    `json:"instance"`
	Client    string    `json:"client"`
	Name      string    `json:"name,omitempty"` // friendly display name, if set
	Domain    string    `json:"domain"`
	Action    string    `json:"action"`
	// Proto is the receiving listener ("doh" or "dns"); "" for rows written
	// before transport tracking.
	Proto    string `json:"proto,omitempty"`
	Upstream string `json:"upstream,omitempty"`
	// BlockList names the list/policy that blocked this query ("" when the
	// query was not blocked).
	BlockList string `json:"blocklist,omitempty"`
	// QType is the textual RR type of the question (e.g. "A", "TXT", "MX").
	QType string `json:"q_type,omitempty"`
	// IPs holds the A/AAAA rdata (kept for backward compatibility with the
	// Resolved IP column rendering).
	IPs []string `json:"ips,omitempty"`
	// Answers holds every response record in display form (type + data),
	// preserving non-IP answers like TXT/CNAME/MX for the query log.
	Answers []control.Answer `json:"answers,omitempty"`
	// DurationUs is how long the query took to answer, in microseconds.
	// Cached reports whether the answer was served from the response cache.
	DurationUs int64 `json:"duration_us,omitempty"`
	Cached     bool  `json:"cached"`
	// DNSSEC reports that the upstream answer was DNSSEC-validated (AD=1).
	DNSSEC bool `json:"dnssec,omitempty"`
}

// ClientStat is the per-client summary shown on the Clients tab.
type ClientStat struct {
	Client   string    `json:"client"` // DoH client ID or client IP
	Name     string    `json:"name"`   // friendly display name, if set
	Kind     string    `json:"kind"`   // "client" (DoH ID) or "ip"
	Queries  int       `json:"queries"`
	Blocked  int       `json:"blocked"`
	LastSeen time.Time `json:"last_seen"`
}

// TopDomain is one entry of the dashboard's most-queried list.
type TopDomain struct {
	Domain  string `json:"domain"`
	Queries int    `json:"queries"`
	Blocked int    `json:"blocked"`
}

// UpstreamError is a single upstream failure event streamed from an instance.
type UpstreamError struct {
	ID        int64     `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Instance  string    `json:"instance"` // instance label
	Domain    string    `json:"domain"`
	Message   string    `json:"message"`
}

// UpstreamErrorStat groups identical upstream failures for the errors
// drill-down page: how many times a given error happened, and when.
type UpstreamErrorStat struct {
	Message   string    `json:"message"`
	Domain    string    `json:"domain"`
	Instance  string    `json:"instance"`
	Count     int       `json:"count"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// ClientStats aggregates query-log activity by client (DoH client ID or source
// IP), most active first, capped at limit.
func (s *QueryLogStore) ClientStats(ctx context.Context, instance string, since time.Time, limit int) ([]ClientStat, error) {
	query := `SELECT ql.client, COALESCE(MAX(cn.name), ''), COUNT(*), SUM(CASE WHEN ql.action = 'BLOCK' THEN 1 ELSE 0 END), MAX(ql.timestamp) FROM query_log ql LEFT JOIN client_names cn ON cn.client = ql.client WHERE ql.timestamp >= ? AND ql.domain != 'health_check' AND ql.domain != ''`
	args := []interface{}{since}
	if instance != "" {
		query += " AND ql.instance = ?"
		args = append(args, instance)
	}
	query += " GROUP BY ql.client ORDER BY COUNT(*) DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ClientStat
	for rows.Next() {
		var c ClientStat
		var blocked sql.NullInt64
		var last string
		if err := rows.Scan(&c.Client, &c.Name, &c.Queries, &blocked, &last); err != nil {
			return nil, err
		}
		c.Blocked = int(blocked.Int64)
		c.LastSeen = parseQueryTS(last)
		if net.ParseIP(c.Client) != nil {
			c.Kind = "ip"
		} else {
			c.Kind = "client"
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// TopDomains returns the most-queried domains within the range, by total query
// count, with the blocked subset of each. action filters by query outcome:
// "" (any), "PASS" or "BLOCK" (anything else behaves as ""). health_check
// probes and empty (rate-limited before the domain was known) entries are
// excluded.
func (s *QueryLogStore) TopDomains(ctx context.Context, instance string, since time.Time, limit int, action string) ([]TopDomain, error) {
	query := `SELECT ql.domain, COUNT(*), SUM(CASE WHEN ql.action = 'BLOCK' THEN 1 ELSE 0 END) FROM query_log ql WHERE ql.timestamp >= ? AND ql.domain != 'health_check' AND ql.domain != ''`
	args := []interface{}{since}
	if instance != "" {
		query += " AND ql.instance = ?"
		args = append(args, instance)
	}
	if action == "PASS" || action == "BLOCK" {
		query += " AND ql.action = ?"
		args = append(args, action)
	}
	query += " GROUP BY ql.domain ORDER BY COUNT(*) DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TopDomain
	for rows.Next() {
		var td TopDomain
		var blocked sql.NullInt64
		if err := rows.Scan(&td.Domain, &td.Queries, &blocked); err != nil {
			return nil, err
		}
		td.Blocked = int(blocked.Int64)
		out = append(out, td)
	}
	if out == nil {
		out = []TopDomain{}
	}
	return out, rows.Err()
}

// InstanceCacheStat is one instance's cache hit/miss tally for a time range.
type InstanceCacheStat struct {
	Queries       int     `json:"queries"`
	CachedQueries int     `json:"cached_queries"`
	PercentCached float64 `json:"percent_cached"`
	AvgCachedUs   float64 `json:"avg_cached_us"`  // avg latency of cache hits (microseconds, 0 if none)
	AvgFetchedUs  float64 `json:"avg_fetched_us"` // avg latency of cache misses (microseconds, 0 if none)
}

// TopCachedDomain is a domain frequently served from the response cache — the
// domains getting the most cache hits within the window.
type TopCachedDomain struct {
	Domain      string  `json:"domain"`
	CacheHits   int     `json:"cache_hits"`    // cached answers in the window
	CacheMisses int     `json:"cache_misses"`  // uncached (fresh) fetches in the window
	HitRate     float64 `json:"hit_rate"`      // cache_hits / (cache_hits + cache_misses)
	AvgCachedUs float64 `json:"avg_cached_us"` // avg latency of cache hits
}

// TopCachedDomains returns the domains with the most cache hits (i.e. the
// domains most frequently served from cache) within the time window, most
// cached first. Blocked queries and health checks are excluded.
// offset/limit page through the grouped results.
func (s *QueryLogStore) TopCachedDomains(ctx context.Context, instance string, since time.Time, offset, limit int) ([]TopCachedDomain, error) {
	query := `SELECT ql.domain, COALESCE(SUM(CASE WHEN ql.cached = 1 THEN 1 ELSE 0 END), 0), COALESCE(SUM(CASE WHEN ql.cached = 0 THEN 1 ELSE 0 END), 0), COALESCE(AVG(CASE WHEN ql.cached = 1 AND ql.duration_us > 0 THEN ql.duration_us END), 0) FROM query_log ql WHERE ql.timestamp >= ? AND ql.domain != 'health_check' AND ql.domain != '' AND ql.action = 'PASS'`
	args := []interface{}{since}
	if instance != "" {
		query += " AND ql.instance = ?"
		args = append(args, instance)
	}
	query += " GROUP BY ql.domain ORDER BY SUM(CASE WHEN ql.cached = 1 THEN 1 ELSE 0 END) DESC LIMIT ? OFFSET ?"
	args = append(args, limit, offset)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TopCachedDomain
	for rows.Next() {
		var d TopCachedDomain
		if err := rows.Scan(&d.Domain, &d.CacheHits, &d.CacheMisses, &d.AvgCachedUs); err != nil {
			return nil, err
		}
		total := d.CacheHits + d.CacheMisses
		if total > 0 {
			d.HitRate = float64(d.CacheHits) / float64(total) * 100
		}
		out = append(out, d)
	}
	if out == nil {
		out = []TopCachedDomain{}
	}
	return out, rows.Err()
}

// TopCachedDomainsCount returns the total number of distinct domains that have
// at least one cache hit in the time window, for the given instance (or all
// instances if ""). This backs pagination in the cache stats UI.
func (s *QueryLogStore) TopCachedDomainsCount(ctx context.Context, instance string, since time.Time) (int, error) {
	query := `SELECT COUNT(DISTINCT ql.domain) FROM query_log ql WHERE ql.timestamp >= ? AND ql.domain != 'health_check' AND ql.domain != '' AND ql.action = 'PASS' AND ql.cached = 1`
	args := []interface{}{since}
	if instance != "" {
		query += " AND ql.instance = ?"
		args = append(args, instance)
	}
	var n int
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// cacheStatsQuery is the window-scoped per-instance aggregate behind the Cache
// Stats page. cacheStatsSQL pins it to idx_query_log_cache_stats: with a plain
// `FROM query_log` SQLite prefers idx_query_log_instance to avoid sorting by
// instance, which scans the whole retention window (7 days) and does a table
// lookup per row, even for a 1 hour range. The covering index keeps the scan on
// the requested window and off the fat answers/ips columns.
const cacheStatsQuery = `SELECT ql.instance, COUNT(*), COALESCE(SUM(CASE WHEN ql.cached = 1 THEN 1 ELSE 0 END), 0), COALESCE(AVG(CASE WHEN ql.cached = 1 AND ql.duration_us > 0 THEN ql.duration_us END), 0), COALESCE(AVG(CASE WHEN ql.cached = 0 AND ql.duration_us > 0 THEN ql.duration_us END), 0) FROM query_log ql WHERE ql.timestamp >= ? AND ql.domain != 'health_check' AND ql.domain != '' AND ql.action = 'PASS'`

// cacheStatsSQL builds the per-instance aggregate, optionally pinned to the
// covering index. pinned=false is the fallback for a database where that index
// could not be built: the same numbers from a slower scan, never an error.
func cacheStatsSQL(instance string, pinned bool) string {
	q := cacheStatsQuery
	if pinned {
		q = strings.Replace(q, "query_log ql", "query_log ql INDEXED BY idx_query_log_cache_stats", 1)
	}
	if instance != "" {
		q += " AND ql.instance = ?"
	}
	return q + " GROUP BY ql.instance ORDER BY ql.instance"
}

// CacheStats returns per-instance cache hit/miss tallies for "pass" (resolved)
// queries in the time range. Blocked queries and health checks never pass
// through the cache and are excluded, so the percentage reflects resolved
// queries only. When instance is non-empty only that instance is returned.
// Average latencies for cached (hit) and fetched (miss) queries are also
// returned in microseconds.
func (s *QueryLogStore) CacheStats(ctx context.Context, instance string, since time.Time) (map[string]InstanceCacheStat, error) {
	args := []interface{}{since}
	if instance != "" {
		args = append(args, instance)
	}

	// Gate the retry on the value that chose the SQL, not a fresh read: a
	// concurrent request may already have cleared the flag, and that must not
	// turn this request into the very error the fallback exists to absorb.
	pinned := s.hasCacheStatsIndex.Load()
	rows, err := s.db.QueryContext(ctx, cacheStatsSQL(instance, pinned), args...)
	if err != nil && pinned && strings.Contains(err.Error(), "no such index") {
		// The index was dropped or the DB restored underneath us: drop the pin
		// for good and retry once, so the page degrades to the old slow scan
		// instead of failing until the next restart.
		s.hasCacheStatsIndex.Store(false)
		rows, err = s.db.QueryContext(ctx, cacheStatsSQL(instance, false), args...)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]InstanceCacheStat)
	for rows.Next() {
		var inst string
		var c InstanceCacheStat
		if err := rows.Scan(&inst, &c.Queries, &c.CachedQueries, &c.AvgCachedUs, &c.AvgFetchedUs); err != nil {
			return nil, err
		}
		if c.Queries > 0 {
			c.PercentCached = float64(c.CachedQueries) / float64(c.Queries) * 100
		}
		out[inst] = c
	}
	return out, rows.Err()
}

// TimeSeriesPoint represents a single point in a time series
type TimeSeriesPoint struct {
	Timestamp      time.Time `json:"timestamp"`
	TotalQueries   int       `json:"total_queries"`
	BlockedQueries int       `json:"blocked_queries"`
}

// StatsSample is a periodic snapshot of an instance's cumulative counters.
// Deltas between consecutive samples are computed at query time, so the series
// survives both controller and instance restarts without double counting.
type StatsSample struct {
	ID        int64
	Timestamp time.Time
	Instance  string
	Queries   uint64 // cumulative since instance (re)start
	Blocked   uint64
	Errors    uint64
	// DurationUs is the cumulative answer time of all served queries in
	// microseconds; deltas give the range's average response time.
	DurationUs uint64
}

// PerInstanceStats is the aggregate of a single instance over a time range.
type PerInstanceStats struct {
	Queries int `json:"queries"`
	Blocked int `json:"blocked"`
}

// StatsAggregate is the aggregated statistics for a time range.
type StatsAggregate struct {
	TotalQueries   int `json:"total_queries"`
	BlockedQueries int `json:"blocked_queries"`
	UpstreamErrors int `json:"upstream_errors"`
	// AvgQPS is the fleet-wide average query rate over the sampled span of the
	// range (total queries ÷ elapsed seconds), so it reflects actual coverage
	// rather than the whole requested window.
	AvgQPS float64 `json:"avg_qps"`
	// AvgUs is the fleet-wide mean answer time in microseconds over the same
	// span, from the instances' cumulative duration counter deltas.
	AvgUs       float64                      `json:"avg_us"`
	PerInstance map[string]*PerInstanceStats `json:"per_instance"`
	Series      []TimeSeriesPoint            `json:"series"`
}

// NewQueryLogStore creates a new query log store backed by SQLite
func NewQueryLogStore(dbPath string) (*QueryLogStore, error) {
	if dir := filepath.Dir(dbPath); dir != "" {
		if err := os.MkdirAll(dir, 0750); err != nil {
			return nil, fmt.Errorf("create query log db dir: %w", err)
		}
		// Best-effort: the dir may be root-owned (e.g. /var/lib/blipc in
		// tests); never fail store init over a defensive chmod.
		if err := os.Chmod(dir, 0750); err != nil {
			log.Printf("blipc: warning: chmod query log db dir: %v", err)
		}
	}
	db, err := sql.Open("sqlite", withBusyTimeout(dbPath))
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}

	// Enable WAL mode for better concurrency
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		return nil, fmt.Errorf("enable WAL: %w", err)
	}

	// Create table
	schema := `
	CREATE TABLE IF NOT EXISTS query_log (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME NOT NULL,
		instance TEXT NOT NULL,
		client TEXT NOT NULL,
		domain TEXT NOT NULL,
		action TEXT NOT NULL,
		upstream TEXT,
		q_type TEXT,
		ips TEXT,
		answers TEXT,
		duration_us INTEGER,
		cached INTEGER,
		proto TEXT,
		dnssec INTEGER
	);
	CREATE INDEX IF NOT EXISTS idx_query_log_timestamp ON query_log(timestamp);
	CREATE INDEX IF NOT EXISTS idx_query_log_instance ON query_log(instance);
	CREATE TABLE IF NOT EXISTS stats_samples (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME NOT NULL,
		instance TEXT NOT NULL,
		queries INTEGER NOT NULL,
		blocked INTEGER NOT NULL,
		errors INTEGER NOT NULL,
		duration_us INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX IF NOT EXISTS idx_stats_samples_timestamp ON stats_samples(timestamp);
	CREATE TABLE IF NOT EXISTS client_names (
		client TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		updated_at DATETIME NOT NULL
	);
	CREATE TABLE IF NOT EXISTS upstream_errors (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME NOT NULL,
		last_seen DATETIME,
		instance TEXT NOT NULL,
		domain TEXT NOT NULL,
		message TEXT NOT NULL,
		count INTEGER NOT NULL DEFAULT 1
	);
	CREATE INDEX IF NOT EXISTS idx_upstream_errors_timestamp ON upstream_errors(timestamp);
	`
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("create schema: %w", err)
	}
	// Best-effort hardening: if the file is not owned by the current user
	// (e.g. it was created by root during install), chmod fails with EPERM but
	// the database is still fully usable. Do not take the query log down over a
	// defensive chmod.
	if err := os.Chmod(dbPath, 0600); err != nil {
		log.Printf("blipc: warning: chmod query log db: %v", err)
	}
	// SQLite sidecars (WAL/SHM/journal) inherit the process umask, not the DB
	// mode: lock them down best-effort too so query history isn't world-readable.
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		_ = os.Chmod(dbPath+suffix, 0600)
	}
	// Add columns to existing databases (no-ops if already present)
	for _, col := range []string{
		"ALTER TABLE query_log ADD COLUMN q_type TEXT",
		"ALTER TABLE query_log ADD COLUMN answers TEXT",
		"ALTER TABLE query_log ADD COLUMN ips TEXT",
		"ALTER TABLE query_log ADD COLUMN duration_us INTEGER",
		"ALTER TABLE query_log ADD COLUMN cached INTEGER",
		"ALTER TABLE query_log ADD COLUMN blocklist TEXT",
		"ALTER TABLE query_log ADD COLUMN proto TEXT",
		"ALTER TABLE query_log ADD COLUMN dnssec INTEGER",
		"ALTER TABLE stats_samples ADD COLUMN duration_us INTEGER NOT NULL DEFAULT 0",
		"ALTER TABLE upstream_errors ADD COLUMN last_seen DATETIME",
		"ALTER TABLE upstream_errors ADD COLUMN count INTEGER NOT NULL DEFAULT 1",
	} {
		_, _ = db.Exec(col)
	}
	// Covering index for the cache-stats page (window-scoped hit/miss + latency
	// aggregation). Created after the ALTERs above: an old database gains the
	// cached/duration_us columns only there. Best-effort, like those ALTERs: a
	// query log without the index is slower, not broken, so a failed build must
	// never take query logging down with it. Retried on every start until it
	// succeeds, at roughly 5-10s per million retained rows during which the
	// listener is not up yet (a restart mid-build discards the progress).
	var haveCacheStatsIndex int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_query_log_cache_stats'`).Scan(&haveCacheStatsIndex); err == nil && haveCacheStatsIndex == 0 {
		log.Printf("blipc: building query log cache-stats index (blocks startup, ~5-10s per million retained rows)")
	}
	_, cacheIdxErr := db.Exec(`CREATE INDEX IF NOT EXISTS idx_query_log_cache_stats ON query_log(timestamp, action, cached, domain, duration_us, instance)`)
	if cacheIdxErr != nil {
		log.Printf("blipc: warning: query log cache-stats index unavailable: %v (cache stats fall back to a slower scan)", cacheIdxErr)
	}

	// Start cleanup goroutine
	store := &QueryLogStore{
		db:   db,
		buf:  make(chan QueryLogEntry, 4096),
		stop: make(chan struct{}),
	}
	store.hasCacheStatsIndex.Store(cacheIdxErr == nil)
	store.retention.Store(int64(defaultQueryLogRetention))
	store.wg.Add(2)
	go store.batchWriter()
	go store.cleanupLoop()

	return store, nil
}

// truncateAnswersForJSON drops trailing answers until the JSON encoding fits
// within maxAnswersJSON (or the slice is empty). It bounds per-event storage
// before Enqueue/insert so one huge answer set cannot bloat SQLite.
// The encoded prefix length is monotonic in the cut point, so binary-search
// it (log n marshals, not n) instead of trimming one answer at a time.
func truncateAnswersForJSON(answers []control.Answer) []control.Answer {
	if len(answers) == 0 {
		return answers
	}
	b, _ := json.Marshal(answers)
	if len(b) <= maxAnswersJSON {
		return answers
	}
	lo, hi := 0, len(answers)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		b, _ := json.Marshal(answers[:mid])
		if len(b) <= maxAnswersJSON {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return answers[:lo]
}

// row renders the columns shared by the single- and batched-insert paths.
func (e QueryLogEntry) row() (ips, ans string, cached, dnssec int) {
	ips = strings.Join(e.IPs, ",")
	b, _ := json.Marshal(truncateAnswersForJSON(e.Answers))
	ans = string(b)
	if e.Cached {
		cached = 1
	}
	if e.DNSSEC {
		dnssec = 1
	}
	return ips, ans, cached, dnssec
}

// Insert adds a new query log entry
func (s *QueryLogStore) Insert(ctx context.Context, e QueryLogEntry) error {
	ips, ans, cached, dnssec := e.row()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO query_log (timestamp, instance, client, domain, action, upstream, q_type, blocklist, ips, answers, duration_us, cached, proto, dnssec) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.Timestamp, e.Instance, e.Client, e.Domain, e.Action, e.Upstream, e.QType, e.BlockList, ips, ans, e.DurationUs, cached, e.Proto, dnssec)
	return err
}

// Query returns entries within the time range. offset/limit page through the
// results backwards in time (newest first); ordering is stable on (timestamp,
// id) DESC so consecutive pages never duplicate or skip a row. An empty action
// means "any action"; pass "PASS" or "BLOCK" to narrow by query outcome.
// cached is "" (any), "1" (cached only) or "0" (uncached only).
// logFilter appends the shared instance/action/cached/text predicates. Query
// and QueryCount must build them in one place: the page and its total can
// never disagree (e.g. a friendly-name filter matching rows but counting 0).
func logFilter(query string, args []interface{}, instance, action, cached, filter, proto string) (string, []interface{}) {
	if instance != "" {
		query += " AND ql.instance = ?"
		args = append(args, instance)
	}
	if action != "" {
		query += " AND ql.action = ?"
		args = append(args, action)
	}
	if proto == "dns" || proto == "doh" {
		query += " AND ql.proto = ?"
		args = append(args, proto)
	}
	if cached != "" {
		query += " AND ql.cached = ?"
		args = append(args, cached)
	}
	if terms := filterTerms(filter); len(terms) > 0 {
		// Commas separate alternative searches: "client1,client2" matches
		// queries from either client. Each term keeps the original any-field
		// substring match (client, friendly name, domain or action), and the
		// terms are OR'd together. Escape LIKE wildcards so a user filter is
		// matched literally: % _ and the escape char itself must not act as
		// wildcards. The query lowercases the columns, so lowercase each term.
		clauses := make([]string, 0, len(terms))
		for _, term := range terms {
			fl := "%" + escapeLike(strings.ToLower(term)) + "%"
			clauses = append(clauses, "(LOWER(ql.client) LIKE ? ESCAPE '\\' OR LOWER(cn.name) LIKE ? ESCAPE '\\' OR LOWER(ql.domain) LIKE ? ESCAPE '\\' OR LOWER(ql.action) LIKE ? ESCAPE '\\')")
			args = append(args, fl, fl, fl, fl)
		}
		query += " AND (" + strings.Join(clauses, " OR ") + ")"
	}
	return query, args
}

// maxFilterTerms bounds the comma-separated search terms so a crafted filter
// cannot grow the predicate list without limit (each term adds four LIKE
// parameters).
const maxFilterTerms = 20

// filterTerms splits a query-log filter on commas, trimming whitespace and
// dropping empty entries so "a, b,," behaves like "a,b".
func filterTerms(filter string) []string {
	var terms []string
	for _, t := range strings.Split(filter, ",") {
		if t = strings.TrimSpace(t); t != "" {
			terms = append(terms, t)
			if len(terms) == maxFilterTerms {
				break
			}
		}
	}
	return terms
}

// escapeLike escapes the LIKE metacharacters % _ and \ with a backslash so
// they match literally under ESCAPE '\'.
func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func (s *QueryLogStore) Query(ctx context.Context, instance, filter, action, cached, proto string, since time.Time, offset, limit int) ([]QueryLogEntry, error) {
	entries, _, err := s.QueryPage(ctx, instance, filter, action, cached, proto, since, offset, limit)
	return entries, err
}

// QueryPage is Query plus the exact total: entries come from one indexed
// page query (no window count — COUNT(*) OVER() forces SQLite to materialize
// every matching row including the answers JSON blob before LIMIT, ~8x
// slower on first load), and the total from a second, blob-free QueryCount
// over the same predicates (audit 2026-10-01 #13: with a text filter the
// shared predicates are 4 unindexed LOWER() LIKE '%..%' matches).
// ponytail: still a full scan under a text filter — an FTS5 index on
// (client, domain, action) if this stays slow at scale.
func (s *QueryLogStore) QueryPage(ctx context.Context, instance, filter, action, cached, proto string, since time.Time, offset, limit int) ([]QueryLogEntry, int, error) {
	query := `SELECT ql.id, ql.timestamp, ql.instance, ql.client, COALESCE(cn.name, ''), ql.domain, ql.action, ql.proto, ql.upstream, ql.q_type, ql.blocklist, ql.ips, ql.answers, ql.duration_us, ql.cached, ql.dnssec FROM query_log ql LEFT JOIN client_names cn ON cn.client = ql.client WHERE ql.timestamp >= ? AND ql.domain != 'health_check' AND ql.domain != ''`
	args := []interface{}{since}
	query, args = logFilter(query, args, instance, action, cached, filter, proto)

	query += " ORDER BY ql.timestamp DESC, ql.id DESC LIMIT ? OFFSET ?"
	args = append(args, limit, offset)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var results []QueryLogEntry
	for rows.Next() {
		var e QueryLogEntry
		var ts string
		var qProto, qType, bl, ips, ans sql.NullString
		var dur, cached, dnssec sql.NullInt64
		if err := rows.Scan(&e.ID, &ts, &e.Instance, &e.Client, &e.Name, &e.Domain, &e.Action, &qProto, &e.Upstream, &qType, &bl, &ips, &ans, &dur, &cached, &dnssec); err != nil {
			return nil, 0, err
		}
		e.Timestamp = parseQueryTS(ts)
		if qProto.Valid {
			e.Proto = qProto.String
		}
		if qType.Valid {
			e.QType = qType.String
		}
		if bl.Valid {
			e.BlockList = bl.String
		}
		if ips.Valid && ips.String != "" {
			e.IPs = strings.Split(ips.String, ",")
		}
		if ans.Valid && ans.String != "" {
			_ = json.Unmarshal([]byte(ans.String), &e.Answers)
		}
		e.DurationUs = dur.Int64
		e.Cached = cached.Valid && cached.Int64 != 0
		e.DNSSEC = dnssec.Valid && dnssec.Int64 != 0
		results = append(results, e)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	// Blob-free count over the same predicates, so the total is exact on
	// every page including overrun ones — and far cheaper than a window
	// count that drags the answers JSON through the sort.
	total, err := s.QueryCount(ctx, instance, filter, action, cached, proto, since)
	if err != nil {
		return nil, 0, err
	}
	return results, total, nil
}

// QueryCount returns the total number of query log entries that match the
// (instance, filter, action, cached, since) constraints, regardless of any
// limit/offset paging.
func (s *QueryLogStore) QueryCount(ctx context.Context, instance, filter, action, cached, proto string, since time.Time) (int, error) {
	// Same FROM/JOIN as Query (client is the join key, so COUNT(*) is exact)
	// with the shared predicates, so the total always matches the pages.
	query := `SELECT COUNT(*) FROM query_log ql LEFT JOIN client_names cn ON cn.client = ql.client WHERE ql.timestamp >= ? AND ql.domain != 'health_check' AND ql.domain != ''`
	args := []interface{}{since}
	query, args = logFilter(query, args, instance, action, cached, filter, proto)
	var n int
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// SetClientName upserts the friendly display name for a client (DoH client ID
// or source IP). An empty name removes the mapping.
func (s *QueryLogStore) SetClientName(ctx context.Context, client, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		_, err := s.db.ExecContext(ctx, `DELETE FROM client_names WHERE client = ?`, client)
		return err
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO client_names (client, name, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(client) DO UPDATE SET name = excluded.name, updated_at = excluded.updated_at`,
		client, name, time.Now())
	return err
}

// ClientNames returns the full client → friendly-name mapping.
func (s *QueryLogStore) ClientNames(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT client, name FROM client_names`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]string)
	for rows.Next() {
		var c, n string
		if err := rows.Scan(&c, &n); err != nil {
			return nil, err
		}
		out[c] = n
	}
	return out, rows.Err()
}

// upstreamErrKey identifies one coalesced failure row.
type upstreamErrKey struct {
	instance, domain, message string
}

// RecordUpstreamError stores an upstream failure, coalescing repeats of the
// same instance+domain+message into one row with a count. One row per failed
// query made the errors page scan millions of identical rows during an
// outage; the page wants how often, not every occurrence.
func (s *QueryLogStore) RecordUpstreamError(ctx context.Context, e UpstreamError) error {
	k := upstreamErrKey{e.Instance, e.Domain, e.Message}
	s.errMu.Lock()
	id, tracked := s.errIDs[k]
	s.errMu.Unlock()
	if tracked {
		res, err := s.db.ExecContext(ctx,
			`UPDATE upstream_errors SET count = count + 1, last_seen = MAX(COALESCE(last_seen, timestamp), ?) WHERE id = ?`,
			e.Timestamp, id)
		if err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				return nil
			}
			// Pruned by retention: forget the id and insert a fresh row.
			s.errMu.Lock()
			delete(s.errIDs, k)
			s.errMu.Unlock()
		} else {
			return err
		}
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO upstream_errors (timestamp, last_seen, instance, domain, message, count) VALUES (?, ?, ?, ?, ?, 1)`,
		e.Timestamp, e.Timestamp, e.Instance, e.Domain, e.Message)
	if err != nil {
		return err
	}
	newID, err := res.LastInsertId()
	if err != nil {
		return nil // the row is stored; coalescing is best effort
	}
	s.errMu.Lock()
	if s.errIDs == nil {
		s.errIDs = make(map[upstreamErrKey]int64)
	}
	if len(s.errIDs) < maxTrackedUpstreamErrors {
		s.errIDs[k] = newID
	}
	s.errMu.Unlock()
	return nil
}

// UpstreamErrorStats returns upstream failures within the range, grouped by
// message/domain/instance so the dashboard can show how many times each error
// happened and when. Most frequent (then most recent) first.
func (s *QueryLogStore) UpstreamErrorStats(ctx context.Context, instance string, since time.Time, limit int) ([]UpstreamErrorStat, error) {
	query := `SELECT message, domain, instance, SUM(count), MIN(timestamp), MAX(COALESCE(last_seen, timestamp)) FROM upstream_errors WHERE COALESCE(last_seen, timestamp) >= ?`
	args := []interface{}{since}
	if instance != "" {
		query += " AND instance = ?"
		args = append(args, instance)
	}
	query += " GROUP BY message, domain, instance ORDER BY SUM(count) DESC, MAX(COALESCE(last_seen, timestamp)) DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []UpstreamErrorStat
	for rows.Next() {
		var st UpstreamErrorStat
		var first, last string
		if err := rows.Scan(&st.Message, &st.Domain, &st.Instance, &st.Count, &first, &last); err != nil {
			return nil, err
		}
		st.FirstSeen = parseQueryTS(first)
		st.LastSeen = parseQueryTS(last)
		out = append(out, st)
	}
	if out == nil {
		out = []UpstreamErrorStat{}
	}
	return out, rows.Err()
}

// UpstreamErrorCount returns how many upstream failures are stored within the
// window. It backs the dashboard stat so the count matches what the Upstream
// Errors page shows (and both drop to zero when errors are cleared).
func (s *QueryLogStore) UpstreamErrorCount(ctx context.Context, instance string, since time.Time) (int, error) {
	query := `SELECT COALESCE(SUM(count), 0) FROM upstream_errors WHERE COALESCE(last_seen, timestamp) >= ?`
	args := []interface{}{since}
	if instance != "" {
		query += " AND instance = ?"
		args = append(args, instance)
	}
	var n int
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// ClearUpstreamErrors removes stored upstream failures. An empty instance
// clears the whole table; otherwise only that instance's errors are dropped.
func (s *QueryLogStore) ClearUpstreamErrors(ctx context.Context, instance string) error {
	s.errMu.Lock()
	if instance == "" {
		s.errIDs = nil
	} else {
		for k := range s.errIDs {
			if k.instance == instance {
				delete(s.errIDs, k)
			}
		}
	}
	s.errMu.Unlock()
	if instance == "" {
		_, err := s.db.ExecContext(ctx, `DELETE FROM upstream_errors`)
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM upstream_errors WHERE instance = ?`, instance)
	return err
}

// AddStatsSample records a snapshot of an instance's cumulative counters.
func (s *QueryLogStore) AddStatsSample(ctx context.Context, e StatsSample) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO stats_samples (timestamp, instance, queries, blocked, errors, duration_us) VALUES (?, ?, ?, ?, ?, ?)`,
		e.Timestamp, e.Instance, e.Queries, e.Blocked, e.Errors, e.DurationUs)
	return err
}

// AggregateStats returns the totals, per-instance breakdown and per-bucket
// time series for the given range. Deltas are computed between consecutive
// samples per instance, so a counter decrease (instance restart) is treated as
// a reset whose full value counts as new activity.
func (s *QueryLogStore) AggregateStats(ctx context.Context, instance string, bucketSize time.Duration, since time.Time) (*StatsAggregate, error) {
	query := `SELECT timestamp, instance, queries, blocked, errors, duration_us FROM stats_samples WHERE timestamp >= ?`
	args := []interface{}{since}
	if instance != "" {
		query += " AND instance = ?"
		args = append(args, instance)
	}
	query += " ORDER BY timestamp ASC"

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	agg := &StatsAggregate{PerInstance: make(map[string]*PerInstanceStats)}
	last := make(map[string]StatsSample) // last cumulative counters per instance
	buckets := make(map[int64]*TimeSeriesPoint)
	secs := int64(bucketSize.Seconds())
	var first, lastTS time.Time // earliest / latest sample timestamp in the range
	var totalDurUs uint64       // cumulative answer time delta over the range
	for rows.Next() {
		var tsStr, inst string
		var q, b, e, dur uint64
		if err := rows.Scan(&tsStr, &inst, &q, &b, &e, &dur); err != nil {
			return nil, err
		}
		ts := parseQueryTS(tsStr)
		if first.IsZero() || ts.Before(first) {
			first = ts
		}
		if ts.After(lastTS) {
			lastTS = ts
		}

		dq, db, de, ddur := uint64(0), uint64(0), uint64(0), uint64(0)
		if prev, ok := last[inst]; ok {
			dq = counterDelta(q, prev.Queries)
			db = counterDelta(b, prev.Blocked)
			de = counterDelta(e, prev.Errors)
			ddur = counterDelta(dur, prev.DurationUs)
		}
		last[inst] = StatsSample{Timestamp: ts, Instance: inst, Queries: q, Blocked: b, Errors: e, DurationUs: dur}

		agg.TotalQueries += int(dq)
		agg.BlockedQueries += int(db)
		agg.UpstreamErrors += int(de)
		totalDurUs += ddur
		pi := agg.PerInstance[inst]
		if pi == nil {
			pi = &PerInstanceStats{}
			agg.PerInstance[inst] = pi
		}
		pi.Queries += int(dq)
		pi.Blocked += int(db)

		bk := ts.Unix() / secs
		pt := buckets[bk]
		if pt == nil {
			pt = &TimeSeriesPoint{Timestamp: time.Unix(bk*secs, 0)}
			buckets[bk] = pt
		}
		pt.TotalQueries += int(dq)
		pt.BlockedQueries += int(db)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Average QPS over the sampled span: the delta sum divided by the elapsed
	// seconds between the earliest and latest sample in the range.
	if agg.TotalQueries > 0 && !lastTS.IsZero() && lastTS.After(first) {
		agg.AvgQPS = float64(agg.TotalQueries) / lastTS.Sub(first).Seconds()
	}
	// Average response time over the same span: mean answer time per query.
	if agg.TotalQueries > 0 {
		agg.AvgUs = float64(totalDurUs) / float64(agg.TotalQueries)
	}

	for _, v := range buckets {
		agg.Series = append(agg.Series, *v)
	}
	sort.Slice(agg.Series, func(i, j int) bool {
		return agg.Series[i].Timestamp.Before(agg.Series[j].Timestamp)
	})
	return agg, nil
}

// counterDelta returns the increase of a counter between samples, treating a
// decrease as an instance restart: the full new value counts as new activity.
func counterDelta(cur, prev uint64) uint64 {
	if cur >= prev {
		return cur - prev
	}
	return cur
}

// ClearQueryLog deletes all query log entries.
func (s *QueryLogStore) ClearQueryLog(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM query_log`)
	return err
}

// ClearStatsSamples deletes all aggregated statistics samples, resetting the
// dashboard totals and charts. The next sample written by an instance becomes
// a fresh baseline (deltas are computed between consecutive samples).
func (s *QueryLogStore) ClearStatsSamples(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM stats_samples`)
	return err
}

// cleanupLoop removes old query log entries (retention window, which also
// covers upstream errors) and stats samples (1 month).
func (s *QueryLogStore) cleanupLoop() {
	defer s.wg.Done()
	defer recoverLog("querylog cleanup")
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-ticker.C:
			ctx := context.Background()
			s.db.ExecContext(ctx, `DELETE FROM query_log WHERE timestamp < ?`, time.Now().Add(-s.Retention()))
			s.db.ExecContext(ctx, `DELETE FROM upstream_errors WHERE timestamp < ?`, time.Now().Add(-s.Retention()))
			s.db.ExecContext(ctx, `DELETE FROM stats_samples WHERE timestamp < ?`, time.Now().Add(-31*24*time.Hour))
		}
	}
}

// Retention returns how long query log entries are kept.
func (s *QueryLogStore) Retention() time.Duration {
	return time.Duration(s.retention.Load())
}

// SetRetention updates how long query log entries are kept and immediately
// prunes anything older than the new window. Durations shorter than an hour
// are clamped up to an hour.
func (s *QueryLogStore) SetRetention(d time.Duration) {
	if d < time.Hour {
		d = time.Hour
	}
	s.retention.Store(int64(d))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s.db.ExecContext(ctx, `DELETE FROM query_log WHERE timestamp < ?`, time.Now().Add(-d))
}

// Enqueue buffers a query-log entry for batched writing. It never blocks the
// caller (the watch-stream consumer): if the buffer is full the entry is
// dropped (and counted) rather than stalling event delivery.
func (s *QueryLogStore) Enqueue(e QueryLogEntry) {
	e.Answers = truncateAnswersForJSON(e.Answers)
	select {
	case s.buf <- e:
	default:
		s.dropped.Add(1)
	}
}

// DroppedEvents returns how many entries were dropped because the buffer was
// full.
func (s *QueryLogStore) DroppedEvents() uint64 {
	return s.dropped.Load()
}

// batchWriter drains the async buffer into SQLite using batched transactions
// so high-frequency block/pass events do not bottleneck the watch stream.
func (s *QueryLogStore) batchWriter() {
	defer s.wg.Done()
	defer recoverLog("querylog batch writer")
	buf := make([]QueryLogEntry, 0, batchMax)
	ticker := time.NewTicker(batchInterval)
	defer ticker.Stop()
	for {
		select {
		case e := <-s.buf:
			buf = append(buf, e)
			if len(buf) >= batchMax {
				s.insertBatch(context.Background(), buf)
				buf = buf[:0]
			}
		case <-ticker.C:
			if len(buf) > 0 {
				s.insertBatch(context.Background(), buf)
				buf = buf[:0]
			}
		case <-s.stop:
			if len(buf) > 0 {
				s.insertBatch(context.Background(), buf)
			}
			return
		}
	}
}

// warnWrite logs a query-log write failure at most once a minute and counts
// the suppressed ones, so a full disk or a stuck lock is visible instead of
// silently emptying the history.
func (s *QueryLogStore) warnWrite(err error) {
	s.writeWarnMu.Lock()
	suppressed := s.writeWarnCount
	if time.Since(s.writeWarnAt) < time.Minute {
		s.writeWarnCount++
		s.writeWarnMu.Unlock()
		return
	}
	s.writeWarnAt, s.writeWarnCount = time.Now(), 0
	s.writeWarnMu.Unlock()
	log.Printf("blipc: query log write failed (%d suppressed in the last minute): %v", suppressed, err)
}

// insertBatch writes entries in a single transaction.
func (s *QueryLogStore) insertBatch(ctx context.Context, entries []QueryLogEntry) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		s.warnWrite(err)
		return
	}
	stmt, err := tx.Prepare(`INSERT INTO query_log (timestamp, instance, client, domain, action, upstream, q_type, blocklist, ips, answers, duration_us, cached, proto, dnssec) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		_ = tx.Rollback()
		s.warnWrite(err)
		return
	}
	defer stmt.Close()
	for _, e := range entries {
		ips, ans, cached, dnssec := e.row()
		if _, err := stmt.Exec(e.Timestamp, e.Instance, e.Client, e.Domain, e.Action, e.Upstream, e.QType, e.BlockList, ips, ans, e.DurationUs, cached, e.Proto, dnssec); err != nil {
			_ = tx.Rollback()
			s.warnWrite(err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		s.warnWrite(err)
	}
}

// Close flushes any buffered entries and closes the database.
func (s *QueryLogStore) Close() error {
	close(s.stop)
	s.wg.Wait()
	return s.db.Close()
}

// parseQueryTS parses the timestamp formats written to SQLite. Entries are
// stored as Go's time.Time.String() text (including a trailing monotonic
// "m=…" reading), but older rows may hold RFC3339Nano or the bare
// "2006-01-02 15:04:05" form, so try each in turn.
func parseQueryTS(s string) time.Time {
	if i := strings.LastIndex(s, " m="); i > 0 {
		s = s[:i]
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999 -0700 MST", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}
