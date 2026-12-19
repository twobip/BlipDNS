# Blocklist Client-Group Scope Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a fleet-wide setting scope the global blocklist (source domains and hand-added blocked domains) to all devices, all client groups, or selected client groups, with unselected/ungrouped clients bypassing it.

**Architecture:** `control.BlocklistScope` travels as a small fleet setting persisted in `controller.yaml`, pushed to `blipd` over `PUT /api/v1/blocklist/scope`, reconciled via `blocklist_scope_hash` in stats, and enforced in `dnsserver.Server` using the existing client-group resolver in `RecordStore`.

**Tech Stack:** Go 1.27 module (Go 1.26 language), `net/http`, `miekg/dns`, YAML (`gopkg.in/yaml.v3`), vanilla ES/HTML/CSS controller dashboard.

**Spec:** `docs/superpowers/specs/2026-12-19-blocklist-client-group-scope-design.md`

## Global Constraints

- Default scope when unset/empty is **All devices** (current behavior unchanged).
- Scope applies to both merged list-source domains and hand-added blocked domains; the allowlist still takes precedence; per-client filter policies are unchanged.
- Membership uses existing `RecordStore.groupFor` rules (longest CIDR prefix, DoH client ID tie-break, lowest group ID tie-break, `Clients: ["*"]` is DoH-only).
- Unknown/deleted group IDs in scope match nobody; do not error.
- Required verification order: `go build ./...` → `go vet ./...` → `go test ./...`.
- Format edited Go files with `gofmt -w`; keep `gofmt -l internal/ cmd/` clean.

## Review Focus

- DoH client-ID membership (not only source CIDRs) affects scope decisions, including `Clients: ["*"]` being DoH-only.
- A client matching a broader selected group but a more-specific unselected group follows the existing effective-group winner (unselected -> bypasses).
- Local records whose CNAME target / A owner is on the blocklist obey the same scope bypass as the qname path.
- A restarted `blipd` that reports a stale/zero scope hash converges without a full blocklist re-upload; an older blipd returning 404 is backed off.
- Deleting a selected client group makes its former members bypass (scope ID matches nobody) and does not block the fleet or error.

---

### Task 1: Shared scope type, normalization, validation, and hash

**Files:**
- Modify: `internal/control/types.go`
- Create: `internal/control/blocklist_scope.go`
- Create: `internal/control/blocklist_scope_test.go`

**Interfaces:**
- Consumes: none.
- Produces:
  - `type BlocklistScope struct { Mode string; Groups []string }` with JSON/YAML tags `mode,omitempty` and `groups,omitempty`.
  - Constants `BlocklistScopeAllDevices = "all_devices"`, `BlocklistScopeAllGroups = "all_groups"`, `BlocklistScopeGroups = "groups"`.
  - `func NormalizeBlocklistScope(s BlocklistScope) BlocklistScope` — trims mode/groups, maps `""` to `all_devices`, sorts `Groups`; returns deep-copied slice.
  - `func ValidateBlocklistScope(s BlocklistScope) error` — accepts empty mode as `all_devices`; rejects unknown mode, non-empty `Groups` unless mode is `groups`, group IDs outside 1–64 chars `[A-Za-z0-9._-]`, duplicate IDs, or more than `maxClientGroups` (1000).
  - `func BlocklistScopeHash(s BlocklistScope) uint64` — FNV-64 over normalized mode + sorted group IDs, independent of input order.
  - `type SetBlocklistScopeRequest struct { Scope BlocklistScope \`json:"scope"\` }` and `type SetBlocklistScopeResponse = BlocklistScope` (or return `BlocklistScope` directly in GET).
  - Add `BlocklistScopeHash uint64 \`json:"blocklist_scope_hash,omitempty"\`` to `StatsResponse`.

- [ ] **Step 1: Write failing tests** in `internal/control/blocklist_scope_test.go`:
  - `TestBlocklistScopeValidation`: accept `{}`, `{Mode:"all_devices"}`, `{Mode:"all_groups"}`, `{Mode:"groups"}`, `{Mode:"groups", Groups:["kids","guest"]}`; reject unknown mode, `all_devices` with groups, `all_groups` with groups, `groups` with invalid ID `"bad id"`, duplicate `["kids","kids"]`, and 1001 groups.
  - `TestNormalizeBlocklistScope`: `{}` → `{Mode:"all_devices"}`; `{Mode:" groups ", Groups:["b"," a "]}` → `{Mode:"groups", Groups:["a","b"]}` and does not alias input slice for non-empty groups.
  - `TestBlocklistScopeHash`: hash of `{}` equals hash of `{Mode:"all_devices"}`; `{Mode:"groups",Groups:["b","a"]}` equals `{Mode:"groups",Groups:["a","b"]}`; mode or group changes alter hash.
- [ ] **Step 2: Run `go test ./internal/control -run TestBlocklistScope -v`** and confirm compile failure for missing symbols.
- [ ] **Step 3: Implement** the type/constants in `types.go` and the three functions in `blocklist_scope.go` using `hash/fnv`, `sort.Strings`, `strings.TrimSpace`.
- [ ] **Step 4: Run `go test ./internal/control`** — all tests pass.
- [ ] **Step 5: Commit**:
  ```bash
  git add internal/control/types.go internal/control/blocklist_scope.go internal/control/blocklist_scope_test.go
  git commit -m "feat(control): add blocklist client-group scope type"
  ```

---

### Task 2: blipd enforcement, management route, stats hash, client method

**Files:**
- Modify: `internal/dnsserver/records.go`
- Modify: `internal/dnsserver/server.go`
- Modify: `internal/control/server.go`
- Modify: `internal/control/client.go`
- Create: `internal/dnsserver/blocklist_scope_test.go`
- Modify: `internal/dnsserver/chain_test.go` (classifyName call signature)

**Interfaces:**
- Consumes: `control.BlocklistScope`, `NormalizeBlocklistScope`, `ValidateBlocklistScope`, `BlocklistScopeHash`, `SetBlocklistScopeRequest`.
- Produces:
  - `func (rs *RecordStore) GroupIDFor(ip net.IP, clientID string, doh bool) string` — locks `rs.mu.RLock`, calls `rs.groupFor(ip, clientID, doh)`, returns group ID or `""`.
  - `func (s *Server) SetBlocklistScope(scope control.BlocklistScope) error` — validates, normalizes, stores compiled immutable scope in `atomic.Pointer[compiledBlocklistScope]`; `func (s *Server) BlocklistScope() control.BlocklistScope`; `func (s *Server) BlocklistScopeHash() uint64`.
  - Unexported `func (s *Server) blocklistApplies(clientIP net.IP, clientID string, doh bool) bool` — nil scope or `all_devices` returns true without group lookup; otherwise resolves `s.rec.GroupIDFor(...)`; `all_groups` returns `groupID != ""`; `groups` returns membership in compiled set.
  - Update `func (s *Server) classifyName(clientIP net.IP, clientID, target string, doh bool) (bool, filter.BlockAction, string, bool)` and `func (s *Server) isLocalBlocked(m *dns.Msg, clientIP net.IP, clientID string, doh bool) bool`; call with `proto == control.ProtoDoH` from `serveInner`, and gate the global blocklist check in both by `s.blocklistApplies(...)`.
  - In `serveInner`, global blocklist condition becomes `s.cfg.Blocklist != nil && s.blocklistApplies(clientIP, clientID, proto == control.ProtoDoH) && s.cfg.Blocklist.IsBlockedNormalized(domain) && !allowed`.
  - `control` `Controllers` adds `BlocklistScope BlocklistScopeController` with interface:
    ```go
    type BlocklistScopeController interface {
        SetBlocklistScope(scope BlocklistScope) error
        BlocklistScope() BlocklistScope
        BlocklistScopeHash() uint64
    }
    ```
    Add `SetBlocklistScopeController(c BlocklistScopeController)`, route `/api/v1/blocklist/scope` via `auth(s.handleBlocklistScope)` (GET returns `BlocklistScope`, PUT/POST decodes `SetBlocklistScopeRequest`, validates, calls setter, returns `AckResponse{OK:true}`), stats fills `st.BlocklistScopeHash` from controller. Wire `ctrl.SetBlocklistScopeController(s)` in `dnsserver.New`, and initialize default compiled scope `all_devices` in `New`.
  - `control.Client.SetBlocklistScope(ctx context.Context, scope BlocklistScope) error` using `c.do(ctx, http.MethodPut, "/api/v1/blocklist/scope", &SetBlocklistScopeRequest{Scope: scope}, nil)`.
- [ ] **Step 1: Write failing tests** in `internal/dnsserver/blocklist_scope_test.go` using `newTestServer(t)` with `srv.rec = NewRecordStore()`, `srv.cfg.Blocklist = blocklist.New()` seeded with `ads.example.net`, and groups `kids` (`192.168.1.0/24`) and `guest` (`192.168.2.0/24`):
  - `TestBlocklistScopeAllDevicesDefault`: ungrouped IP `10.0.0.5` gets NXDOMAIN for `ads.example.net.`; nil scope pointer keeps old behavior.
  - `TestBlocklistScopeModes`: `all_groups` blocks kids and guest but ungrouped `10.0.0.5` resolves upstream (recUp call increments, NOERROR); `groups ["kids"]` blocks kids, guest and ungrouped resolve upstream; `groups []` lets everyone through.
  - `TestBlocklistScopeDoHClientTieBreak`: two equal-CIDR groups `a-generic` and `b-kids` (`Clients:["kids"]`); scope `groups ["b-kids"]`; DoH query with client ID `kids` is blocked, same IP without ID resolves upstream; also a `Clients:["*"]` group matches only `"doh"` proto.
  - `TestBlocklistScopeLocalRecordBypass`: group `kids` has local CNAME `alias.lan.` → `ads.example.net.`; scope `groups ["kids"]`; ungrouped client receives the CNAME (not blocked), kids client is blocked; covers `classifyName`/`isLocalBlocked` gating.
  - `TestBlocklistScopeAPIAndStats`: wire `control.NewServerWithBlocklist` + `ctrl.SetBlocklistScopeController(srv)`; PUT `/api/v1/blocklist/scope` with `{"scope":{"mode":"groups","groups":["kids"]}}` returns 200; GET returns same; `/api/v1/stats` reports `blocklist_scope_hash == control.BlocklistScopeHash(...)`; invalid scope returns 400.
- [ ] **Step 2: Run `go test ./internal/dnsserver -run TestBlocklistScope -v`** and confirm failure/compile error.
- [ ] **Step 3: Implement** the store/server/control changes above, updating every `classifyName` caller (`server.go` closure + local-chain callback and `chain_test.go`).
- [ ] **Step 4: Run `go test ./internal/dnsserver ./internal/control`** — pass.
- [ ] **Step 5: Commit**:
  ```bash
  git add internal/dnsserver/records.go internal/dnsserver/server.go internal/dnsserver/blocklist_scope_test.go internal/dnsserver/chain_test.go internal/control/server.go internal/control/client.go
  git commit -m "feat(blipd): enforce blocklist client-group scope"
  ```

---

### Task 3: Controller persistence, API, push, and reconcile

**Files:**
- Modify: `internal/controller/fleet.go`
- Modify: `internal/controller/server.go`
- Modify: `internal/controller/instance.go`
- Modify: `cmd/blipc/main.go`
- Modify: `internal/controller/controller_test.go` (fake blipd wiring)
- Create: `internal/controller/blocklist_scope_test.go`

**Interfaces:**
- Consumes: `control.BlocklistScope`, `ValidateBlocklistScope`, `NormalizeBlocklistScope`, `BlocklistScopeHash`, `control.Client.SetBlocklistScope`, `StatsResponse.BlocklistScopeHash`.
- Produces:
  - `Fleet` field `blocklistScope control.BlocklistScope` guarded by `f.mu`; methods `BlocklistScope() control.BlocklistScope`, `SetBlocklistScopeDefault(scope control.BlocklistScope)`, `SetBlocklistScope(ctx context.Context, scope control.BlocklistScope) (map[string]string, error)` (normalize+validate, persist `"blocklist scope"`, then `pushBlocklistScope(ctx)`), and unexported `blocklistScopeHash() uint64`.
  - `pushBlocklistScope(ctx)` via `f.fanOut`, clearing `i.scopeRetryAfter` on success.
  - `Instance` field `scopeRetryAfter time.Time`; `maybePushBlocklistScope(ctx, i, reported)` compares `reported.BlocklistScopeHash` to fleet hash, pushes on drift, handles `*control.StatusError` 404 with `5 * time.Minute` backoff and clears retry after success; wire `wg.Add(11)` + goroutine in `Instance.poll` and call after `maybePushBlocklist` on adoption.
  - Controller route `/api/blocklist/scope` (GET returns `{"scope": ...}`, PUT/POST decodes `{"scope": ...}`, validates via `control.ValidateBlocklistScope`, calls `SetBlocklistScope`, returns `{"ok":true,"applied":...}`; 400 invalid, 500 persist failure). `GET /api/blocklist` adds `"scope": s.fleet.BlocklistScope()`.
  - `cmd/blipc` config field `BlocklistScope control.BlocklistScope \`yaml:"blocklist_scope,omitempty"\``; call `fleet.SetBlocklistScopeDefault(cfg.BlocklistScope)` immediately after `restoreBlocklistSettings` (before anything can persist). `Fleet.saveConfig` fullConfig adds `BlocklistScope control.BlocklistScope \`yaml:"blocklist_scope,omitempty"\`` and snapshots/assigns it.
- [ ] **Step 1: Extend fake blipd** in `controller_test.go` with `blocklistScopeRec` (fields `mu`, `scope`, `calls []control.BlocklistScope`, `unsupported bool`) with `applied`, `snapshot`, `callCount`, `hash`; add to `fakeBlipdWithRec` switch/closure, expose `blocklist_scope_hash` in `/api/v1/stats`, and add `/api/v1/blocklist/scope` GET/PUT (PUT decodes `control.SetBlocklistScopeRequest`, 404 when `unsupported`). Analogous to `groupsRec`.
- [ ] **Step 2: Write failing tests** in `internal/controller/blocklist_scope_test.go`:
  - `TestBlocklistScopeAPI`: fake with `blocklistScopeRec`, `NewFleet(cfgPath)`, `addReconcileInstance`, `NewServer`, authed PUT `/api/blocklist/scope` `{"scope":{"mode":"groups","groups":["kids"]}}`; expect 200, fleet scope equals sent, fake received it, `controller.yaml` has `blocklist_scope` with mode/groups; GET `/api/blocklist` includes `"scope"`; invalid mode returns 400 and leaves state unchanged.
  - `TestMaybePushBlocklistScopeReconcilesRestart`: set fleet scope to `{Mode:"all_groups"}`; simulate restarted instance by reported `StatsResponse{BlocklistScopeHash: control.BlocklistScopeHash(control.BlocklistScope{})}` and fresh fake; call `maybePushBlocklistScope`; expect fake scope updated; matching hash causes no extra push.
  - `TestMaybePushBlocklistScopeBacksOffOldBlipd`: set fake `unsupported = true`; call with divergent hash; expect `inst.scopeRetryAfter` in the future; second call before retry does not increase call count.
- [ ] **Step 3: Run `go test ./internal/controller -run TestBlocklistScope -v`** (will not compile until fake/API/fleet exist); implement the controller changes above to pass.
- [ ] **Step 4: Run `go test ./internal/controller ./cmd/blipc`** — pass.
- [ ] **Step 5: Commit**:
  ```bash
  git add internal/controller/fleet.go internal/controller/server.go internal/controller/instance.go internal/controller/controller_test.go internal/controller/blocklist_scope_test.go cmd/blipc/main.go
  git commit -m "feat(controller): persist and push blocklist scope"
  ```

---

### Task 4: Controller dashboard selector

**Files:**
- Modify: `internal/controller/web/index.html`
- Modify: `internal/controller/web/app.js`
- Modify: `internal/controller/web/style.css` (only if existing `.list-select`/`.resolver-*` styles need a small addition)

**Interfaces:**
- Consumes: `GET /api/blocklist` `"scope"` field; `GET /api/client-groups`; `PUT /api/blocklist/scope` body `{"scope":{mode,groups}}`.
- Produces:
  - Blocklists page panel "Apply blocklists to" with `list-select` button `#bl-scope-select` showing `#bl-scope-title` and `#bl-scope-sub`.
  - Modal `#modal-block-scope` reusing resolver-picker styling with checkboxes for All devices, All client groups, and each current client group; Save button `#bl-scope-save`.
  - JS state (`blScope`, `blGroups`, modal draft), `openBlockScopeModal()`, `renderBlScope()`, `saveBlockScope()`; `loadBlocklist()` fetches `/api/client-groups` and reads `d.scope`; `renderBlScope()` called after load/change.
  - Rules: All devices = `{mode:"all_devices",groups:[]}`; All client groups = `{mode:"all_groups",groups:[]}`; toggling individual groups uses `{mode:"groups",groups:[checked ids]}` (empty allowed = everyone bypasses); All devices / All client groups are mutually exclusive and clear group checks; checking any individual group unchecks both special boxes.
  - Summary: `All devices` / `All client groups` / `N client group(s)`; sub shows selected group names or `"No groups selected — every client bypasses"`.
- [ ] **Step 1: Add HTML** panel on `#view-blocklist` and modal `#modal-block-scope` (mirroring `#modal-resolvers` structure; include Escape/overlay-close handlers).
- [ ] **Step 2: Add JS** in `app.js`: state near blocklist state; fetch groups + scope in `loadBlocklist`; renderer + modal open/save/wiring; update after save with toast including `applied` summary; add Escape/overlay handling for the new modal.
- [ ] **Step 3: Verify syntax** with `node --check internal/controller/web/app.js` (if node is installed) and run `go build ./...` to confirm embed compiles.
- [ ] **Step 4: Commit**:
  ```bash
  git add internal/controller/web/index.html internal/controller/web/app.js internal/controller/web/style.css
  git commit -m "feat(web): add blocklist client-group scope picker"
  ```

---

### Task 5: Full verification

**Files:** none expected (fix discoveries in place if needed).

- [ ] **Step 1:** `gofmt -l internal/ cmd/` must print nothing.
- [ ] **Step 2:** `go build ./...` must exit 0.
- [ ] **Step 3:** `go vet ./...` must exit 0.
- [ ] **Step 4:** `go test ./...` must exit 0 (dnsperf tests skip without the binary; do not confuse skips with failures).
- [ ] **Step 5:** `git status --short` clean except any intentional final fixes; commit any verification fixes with a descriptive message.
