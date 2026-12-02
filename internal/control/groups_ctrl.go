package control

// ClientGroupController is the piece of the DNS server the management API can
// reconfigure at runtime: named client groups with their own local DNS records
// (split-horizon views). The controller pushes them from the Client Groups page
// and reads the active set back via stats so its poll loop can converge a
// restarted instance (mirroring the record and cache controllers).
type ClientGroupController interface {
	// SetClientGroups replaces the instance's client groups. Passing nil or
	// an empty slice clears them, so every client uses the fleet-wide
	// records again.
	SetClientGroups(groups []ClientGroup) error
	// GetClientGroups returns the instance's current client groups.
	GetClientGroups() ([]ClientGroup, error)
	// GroupsHash returns a stable checksum of the current groups for the
	// stats readback. Hashing in the store avoids a deep copy of every group
	// (and its records) on each controller poll.
	GroupsHash() uint64
}
