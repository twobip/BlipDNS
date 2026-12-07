# AGENTS.md — BlipDNS

## What this repo is
- Go 1.27.4 toolchain (`go.mod`: `go 1.26.0`, `toolchain go1.27.4` — the toolchain bump is the GO-2026-6859 fix), **vendored** (`vendor/`, `go.mod`). No Makefile. CI lives in `.github/workflows/`: `ci.yml` (build/vet/test), `release.yml` (cuts a **signed** release when `VERSION` changes on `master`), `dev-release.yml` (rolling `dev-latest` tag).
- Three commands, two daemons:
  - `blipd` (`cmd/blipd`) — resolver: classic DNS (UDP/TCP) + DoH (RFC 8484) + management API.
  - `blipc` (`cmd/blipc`) — controller: web dashboard + fleet manager that pushes policy/blocklist/upstream/rate-limit to `blipd` instances over their management API.
  - `blipctl` (`cmd/blipctl`) — CLI controller that drives fleets of `blipd` instances over their management API using a bearer token.

## Layout worth knowing
- `internal/dnsserver` — unified query path: **filter → local records (client-group view, then fleet-wide) → cache → upstream**. Owns the rate limiter and both DoH listeners.
- `internal/control` — **shared** types + the `blipd` management API server `control.Server` and the `control.Client` the controller uses. API contract lives here (request/response structs, routes under `/api/v1/*`).
- `internal/controller` — the fleet manager (used by `blipc`): pushes policy/blocklist/DoH-addr/rate-limit/upstream to instances, persists `controller.yaml`.
- `internal/filter` — per-client CIDR policy store (longest-prefix match) + suffix/wildcard domain matching. Allowlist beats blocklist.
- `internal/upstream` — DoH + UDP resolvers with failover (`MultiResolver`). `UpstreamServer.TimeoutSec` controls per-server failover timeout.
- `internal/cache`, `internal/config`, `internal/certgen`, `internal/blocklist`.
- `deploy/` — example systemd units, configs, and install/uninstall scripts.
- `scripts/install-*.sh` — one-shot install scripts that clone from GitHub, build, and set up systemd.

## Commands (memorize these)
```
go build ./...                                   # everything compiles
go build -o bin/blipd ./cmd/blipd && go build -o bin/blipctl ./cmd/blipctl && go build -o bin/blipc ./cmd/blipc
go vet ./...
gofmt -w <file>                                  # only gofmt files you edit
go test ./...
go test ./internal/dnsserver/                   # a single package
```
- Required order: **build → vet → test**. `go vet` and `go test` are fast and gate the whole repo.
- `go test` is hermetic for the controller (`internal/controller/*_test.go` spins up an in-process fake `blipd` HTTP API — no live daemon needed).
- `gofmt -l internal/ cmd/` is clean.

## Test quirks / gotchas
- The `TestDnsperf*` tests in `internal/dnsserver` require the external `dnsperf` binary and a **live `blipd` on `:53`**. They `t.Skip` when `dnsperf` is absent, so a clean `go test ./...` should not fail on them — if they run and fail, you need the binary + running resolver.
- `bin/` is gitignored build output.
- `*.log` files are gitignored — do not commit them.
- Management API requires a bearer token (`SetMgmtToken`); `blipd` runs `warnConfigPerms` and warns if the config file is group/world readable (it holds tokens).

## Architecture flow (rate-limit feature, as a worked example)
Runtime config of the per-client DNS QPS limit flows **controller → blipd**:
1. Operator: `PUT /api/settings {"rate_limit_qps": N}` (or per-instance override) in the blipc web UI. blipc persists it to `controller.yaml` and pushes.
2. `control.Client.SetRateLimit` → `PUT /api/v1/ratelimit {qps,burst}`.
3. `blipd` management server (`control.Server`) routes to `control.RateLimitController.SetRateLimit` → `dnsserver.Server.SetRateLimit` → `rateLimiter.set`, resetting buckets.
4. Each query: `dnsserver.Server.serve` calls `rateLimiter.allow(client)` (key = source IP post trusted-proxy resolution); REFUSED on excess.
5. `blipd` reports current `rate_limit_qps` in `/api/v1/stats`; the controller reconciles a restarted instance back to its effective value via `maybePushRateLimit`.
When adding runtime-toggled state, always wire it the same way: a control API method on the server, mirrored by `control.Client`, plus controller push + reconcile.

## Architecture flow (upstream timeout, as a worked example)
Per-server failover timeout flows **blipc UI → controller.yaml → blipd**:
1. Operator edits `timeout_sec` (seconds) on an upstream server in the blipc Settings → Upstream Servers panel.
2. `ControlClient.SetUpstream` → `PUT /api/v1/upstream {servers,route}`. The `UpstreamServer.TimeoutSec` field is part of the shared types in `internal/control/types.go`.
3. `blipd` management server routes to `control.UpstreamController.SetUpstream` → `dnsserver.Server.SetUpstream` → rebuilds `upstream.NewPool`, which calls `fromServerSpec(sv.Address, timeoutForServer(sv))`.
4. `timeoutForServer` defaults to 5s when `TimeoutSec == 0`. `NewUDP`/`NewDoH` bake the timeout into their respective client config.
5. At query time, `MultiResolver.Resolve` tries resolvers in priority order; a `Resolve` call that times out (or errors) marks the server down for the 15s cooldown and moves to the next.

## Architecture flow (client groups / split-horizon records, as a worked example)
Per-client DNS answers flow **blipc UI → controller.yaml → blipd**:
1. Operator creates a group on the **Client Groups** page: name, client CIDRs, optional DoH client IDs, and a record set (A/AAAA/CNAME). `PUT /api/client-groups {groups}` validates the whole push (`control.ValidateClientGroups`) and persists `client_groups:` in `controller.yaml`.
2. `Fleet.SetClientGroups` → `control.Client.SetClientGroups` → `PUT /api/v1/clientgroups {groups}`.
3. `blipd` management server (`control.Server`) routes to `control.ClientGroupController.SetClientGroups` → `dnsserver.Server.SetClientGroups` → `RecordStore.SetClientGroups`, which compiles each group's networks and records once and swaps them atomically.
4. At query time `RecordStore.LookupFor(req, clientIP, clientID, doh)` picks the group by longest matching CIDR (a DoH client ID only breaks ties at equal specificity, and only inside a matching network), looks the name up in that group's set, and **falls through to the fleet-wide records** when the group does not define the name. `Networks: ["*"]` is the /0 catch-all (every source address); `Clients: ["*"]` matches every DoH client and makes the group DoH-only, so "all plain" (networks `*` only) and "all DoH" (networks `*` + clients `*`) are two groups, with the DoH one winning the equal-prefix tie. A `*` or /0 network with a *specific* client ID is rejected: an ID cannot scope a group that already matches every address, and IDs are self-asserted, so scope ID groups with CIDRs. An entry prefixed with `!` (`!CIDR` in Networks, `!id` in Clients) subtracts that client from the group; it then falls through to the next group / fleet-wide records, and exclusions never grant access. A group can therefore shadow a name for its members without hiding every other local name from them.
5. Group records are local answers, so they bypass the response cache (like all local records) and the cache needs no per-view partition. PTR synthesis is layered the same way, so a group's private name is not disclosed to non-members.
6. `blipd` reports `groups_hash` (separate from `records_hash`) in `/api/v1/stats`; `blipc` reconciles a restarted instance with `maybePushClientGroups`. The hash is separate so a new controller does not fight an older blipd over a checksum it cannot produce. Groups are fleet-wide: there is no per-instance override.

## Conventions
- `control.Server` handlers are registered on a mux in `internal/control/server.go`; add routes there, not ad hoc.
- A policy/blocklist entry matches the queried name **and** the names the answer carries. `rrTarget` feeds `inspectChain` with CNAME/DNAME/PTR/MX/SRV/NS/SOA/SVCB/HTTPS/NAPTR/CAA/RP targets and A/AAAA owners, so a blocked suffix cannot be reached via an alias **or a reverse lookup**. PTR is judged by its target, so a shared-hosting reverse name inside a blocked suffix returns the block action for every host on that IP — intended, and worth knowing when a blocklist is broad (`*.tracker.net`).
- A DoH client-ID (`/dns-query/<id>`, `filter.Policy.Clients`) is self-asserted: it only selects a policy when the source IP is also inside that policy's `Networks`. An ID-only policy (no networks) never matches — scope ID policies with CIDRs. The `/dns-query/` prefix is optional in `Clients` entries.
- `doh_san` in `blipd.yaml` lists extra DNS names/IPs the generated self-signed DoH cert must cover; a persisted pair that does not cover them is regenerated on restart. The HA VIP is added automatically (from `ha.json` at startup, and on every HA config push — the served cert is swapped live via `GetCertificate`), so `doh_san` is only for other names.
- Controller fleet config persists through `Fleet.*` setters (they save+push) — do not mutate `fleet` fields directly; use `SetDoHDefault`/`SetRateLimitQPSDefault` for startup seeding.
- Per-instance overrides (`InstanceOverride`) are sparse diffs over the fleet default; clearing an override is represented by setting the field to its zero/nil value so it falls through to the fleet default.
- `UpstreamServer.TimeoutSec` of 0 means "use the 5 second default" — never set it to 0 to mean "no timeout".
- A static `admin_token` is **unpinned**: there is no claim-code step, so `adoptedBy` stays empty and any peer that can reach the listener and knows the token has full control. `blipd` therefore refuses to open a non-loopback `admin_addr` with a static token **and no TLS** unless `admin_allow_unpinned_remote: true` is set (DNS/DoH keep serving). A TLS listener only warns — the token is protected in transit, so refusing there would take a working fleet offline on upgrade. Claim-code adoption is the path that pins the API to a controller.
- Adopt claim codes expire after 15 minutes (`claimCodeTTL`). Redeeming an expired code rotates it and rewrites the 0600 adopt-code file rather than dead-ending, so a tokenless instance is never left unadoptable.
- `dnssec` is **delegated** validation, not local: upstream queries get DO=1, and `AD` is honored per `UpstreamServer.TrustAD` (nil = DoT/DoH trusted, plain UDP/TCP not; true/false override, so a local Unbound over UDP can opt in). The server serves AD only when the client set DO or AD and CD=0, and strips DNSSEC RRs for DO=0 clients (RFC 4035). It is runtime-toggled by blipc via `PUT /api/v1/dnssec`; `SetDNSSEC` and `SetUpstream` purge the response cache because AD/DNSSEC filtering differs. The legacy `upstream:` string (and per-policy upstream overrides) has no per-server metadata and follows the transport default.
- Releases are **signed** and the gate is fail-closed: installers and updaters refuse a release with no `SHA256SUMS.sig` (ed25519, key embedded in the root helpers). `stable` = `master/VERSION` → tag `vX.Y.Z`, so **bump `VERSION` on `dev` before merging to `master`** — `release.yml` only fires on a `VERSION` change, and a merge that leaves it unchanged ships nothing while fresh installs refuse the old unsigned tag. A self-update never replaces `/usr/local/sbin/blipd-update|blipd-install|blipc-update|blipc-install`; only re-running the installer does.
