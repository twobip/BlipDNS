package control

import (
	"fmt"
	"net"
)

// UpdateStatus describes the most recent remote self-update operation.
type UpdateStatus struct {
	Running   bool   `json:"running"`
	Message   string `json:"message,omitempty"`
	LastError string `json:"last_error,omitempty"`
	Channel   string `json:"channel,omitempty"`
}

// UpdateChannel is the only branch selection accepted by the updater.
type UpdateChannel string

const (
	ChannelStable UpdateChannel = "stable"
	ChannelDev    UpdateChannel = "dev"
)

func ValidUpdateChannel(ch string) bool {
	return ch == string(ChannelStable) || ch == string(ChannelDev)
}

// UpdateController starts a controlled update of the local blipd binary.
type UpdateController interface {
	StartUpdate(channel string) error
	UpdateStatus() UpdateStatus
}

// UpdateStatusReporter is a subset of UpdateController: just enough to check
// whether the local node is mid-update. The HA manager uses it to surface an
// "updating" flag in HAStatus so the controller can lower VRRP priority.
type UpdateStatusReporter interface {
	UpdateStatus() UpdateStatus
}

// MustBeUnixListener is the same guard for call sites that manage their own
// http.Server (e.g. blipd main): it returns an error when ln is not a Unix
// socket so the caller aborts instead of exposing LocalHandler on TCP.
func MustBeUnixListener(ln net.Listener) error {
	if ln == nil {
		return fmt.Errorf("control: local listener is nil")
	}
	if got := ln.Addr().Network(); got != "unix" {
		return fmt.Errorf("control: LocalHandler must only serve a Unix socket (got network %q)", got)
	}
	return nil
}
