package control

import (
	"fmt"
	"hash/fnv"
	"sort"
	"strings"
)

// BlocklistScope selects which clients the global blocklist applies to.
// Mode "" or "all_devices" applies it to every client; "all_groups" applies
// it only to clients whose effective group is a current client group;
// "groups" applies it only to clients whose effective group ID is listed in
// Groups. Unmatched clients bypass the blocklist.
type BlocklistScope struct {
	Mode   string   `json:"mode,omitempty" yaml:"mode,omitempty"`
	Groups []string `json:"groups,omitempty" yaml:"groups,omitempty"`
}

const (
	BlocklistScopeAllDevices = "all_devices"
	BlocklistScopeAllGroups  = "all_groups"
	BlocklistScopeGroups     = "groups"
)

// SetBlocklistScopeRequest replaces a blipd instance's blocklist client-group
// scope.
type SetBlocklistScopeRequest struct {
	Scope BlocklistScope `json:"scope"`
}

// NormalizeBlocklistScope trims the mode and group IDs, maps an empty mode to
// all_devices, and sorts a copy of the group IDs.
func NormalizeBlocklistScope(s BlocklistScope) BlocklistScope {
	out := BlocklistScope{Mode: strings.TrimSpace(s.Mode)}
	if out.Mode == "" {
		out.Mode = BlocklistScopeAllDevices
	}
	if len(s.Groups) > 0 {
		out.Groups = make([]string, len(s.Groups))
		for i, g := range s.Groups {
			out.Groups[i] = strings.TrimSpace(g)
		}
		sort.Strings(out.Groups)
	}
	return out
}

// ValidateBlocklistScope reports whether s is a valid scope. It accepts an
// empty mode as all_devices.
func ValidateBlocklistScope(s BlocklistScope) error {
	mode := strings.TrimSpace(s.Mode)
	if mode == "" {
		mode = BlocklistScopeAllDevices
	}
	switch mode {
	case BlocklistScopeAllDevices, BlocklistScopeAllGroups:
		if len(s.Groups) > 0 {
			return fmt.Errorf("blocklist scope groups are only valid with mode %q", BlocklistScopeGroups)
		}
		return nil
	case BlocklistScopeGroups:
	default:
		return fmt.Errorf("invalid blocklist scope mode %q", s.Mode)
	}
	if len(s.Groups) > maxClientGroups {
		return fmt.Errorf("too many blocklist scope groups: %d > %d", len(s.Groups), maxClientGroups)
	}
	seen := make(map[string]struct{}, len(s.Groups))
	for _, raw := range s.Groups {
		g := strings.TrimSpace(raw)
		if !validClientID(g) {
			return fmt.Errorf("invalid blocklist scope group id %q (want 1-64 of A-Z a-z 0-9 . _ -)", raw)
		}
		if _, dup := seen[g]; dup {
			return fmt.Errorf("duplicate blocklist scope group id %q", g)
		}
		seen[g] = struct{}{}
	}
	return nil
}

// BlocklistScopeHash returns a stable checksum of the normalized scope for
// controller reconciliation.
func BlocklistScopeHash(s BlocklistScope) uint64 {
	s = NormalizeBlocklistScope(s)
	h := fnv.New64()
	h.Write([]byte(s.Mode))
	h.Write([]byte{0})
	for _, g := range s.Groups {
		h.Write([]byte(g))
		h.Write([]byte{0})
	}
	return h.Sum64()
}
