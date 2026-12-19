# Blocklist Client-Group Scope — Design

**Date:** 2026-12-19
**Status:** Approved
**Branch:** `t3/blocklist-client-group-targeting`

## Intent

Operators want the global blocklist to apply only to selected client groups.
Clients in client groups that are not selected bypass the blocklist and resolve
normally. Example: block ads for the Kids group while the Adults group is not
filtered.

## Goals

- Add a multi-select selector in the **Blocklists** section with:
  - **All devices** — every client, including clients that belong to no group.
  - **All client groups** — every client whose effective group is one of the
    current client groups; ungrouped clients bypass.
  - **Individual client groups** — only clients whose effective group is one of
    the selected groups; all other groups and ungrouped clients bypass.
- Bypass covers the entire global blocklist: merged list-source domains and
  hand-added blocked domains.
- Default when unset/empty is **All devices**, preserving current behavior.
- Allowlist still wins over the blocklist. Per-client filter policies are
  unchanged.

## Non-goals

- Per-source scoping (one scope for the global blocklist).
- Per-instance overrides.
- Changing client-group matching rules.

## Decisions

- **Membership** reuses the existing client-group resolution in
  `RecordStore.groupFor`: longest CIDR prefix wins; a matching DoH client ID
  breaks equal-prefix ties; lowest group ID breaks any remaining tie. A group
  with `Clients: ["*"]` remains DoH-only.
- **Scope is fleet-wide**, persisted as `blocklist_scope` in `controller.yaml`,
  pushed to adopted `blipd` instances, and reconciled by a stats hash.
- **Wire shape:** `control.BlocklistScope{Mode, Groups}` with modes
  `all_devices` (empty string normalizes to this), `all_groups`, and `groups`.
  `Groups` is only valid with mode `groups`. Group IDs are validated for
  charset/length and deduplicated. Unknown/deleted group IDs simply match no
  client.
- **Enforcement in `blipd`:** before the existing global-blocklist check in the
  query path (and the local-record CNAME/A-owner block check), skip the
  blocklist when the client does not match the scope. Group resolution is only
  performed when the scope is not `all_devices`.
- **Transport:** lightweight `PUT /api/v1/blocklist/scope` so changing the scope
  does not re-upload domains. `GET /api/v1/blocklist/scope` is available for
  readback. `/api/v1/stats` reports `blocklist_scope_hash`.
- **Controller reconciliation:** `Fleet` compares the reported scope hash and
  pushes on drift (including after a restart), with a 404 backoff for older
  `blipd` builds, mirroring client-group reconciliation.
- **UI:** use the existing modal checkbox-picker pattern (like the DNSSEC
  resolver picker) opened from a `list-select` button in the Blocklists page.
  **All devices** and **All client groups** are exclusive modes; toggling an
  individual group clears them. Selecting no individual groups in `groups` mode
  means every client bypasses.
- **Cache:** no purge on scope change. Scope is checked before the response
  cache and blocked answers are never cached.

## Approaches considered

1. **Chosen — scope setting enforced in `blipd` using existing groups:** one
   small fleet setting; reuses the group resolver; no duplicate blocklists.
2. **Per-instance/per-group blocklist copies:** rejected; one `blipd` serves
   clients in every group, and duplicating a multi-MB list explodes memory.
3. **Per-group filter policies:** rejected; blocklist domains are a merged
   multi-MB set already, not a policy list.

## Files touched

- `internal/control/types.go`, new `internal/control/blocklist_scope.go`:
  type, constants, normalize/validate/hash.
- `internal/control/server.go`, `internal/control/client.go`: route,
  controller interface, client method, stats field.
- `internal/dnsserver/records.go`: `GroupIDFor` lookup.
- `internal/dnsserver/server.go`: store/compile scope, enforcement, stats hash.
- `internal/controller/fleet.go`, `server.go`, `instance.go`, `cmd/blipc/main.go`:
  persist/push/reconcile, API handler, config load/save.
- `internal/controller/web/index.html`, `app.js` (and `style.css` only if
  needed): selector and modal.
