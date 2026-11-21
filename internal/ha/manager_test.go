package ha

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/twobip/BlipDNS/internal/control"
)

func TestValidateRejectsUnsafeAuthPass(t *testing.T) {
	cfg := control.HAConfig{
		Enabled:           true,
		Mode:              "unicast",
		NodeRole:          "primary",
		Interface:         "eth0",
		SourceIP:          "192.0.2.10",
		PeerIP:            "192.0.2.11",
		VirtualIP:         "192.0.2.1/24",
		VirtualRouterID:   51,
		Priority:          101,
		AdvertIntervalSec: 1,
		AuthPass:          "safe\npass",
	}
	if err := validate(cfg); err == nil || err.Error() != "auth_pass must be 1-8 letters or numbers" {
		t.Fatalf("validate() error = %v, want unsafe auth_pass error", err)
	}
}

func TestManagerPersistsAndRestoresConfig(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "keepalived.conf")
	cfg := control.HAConfig{Enabled: false}

	m := NewManager(configPath)
	if err := m.SetHAConfig(cfg); err != nil {
		t.Fatalf("SetHAConfig() error = %v", err)
	}
	statePath := configPath + ".state"
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("state file was not written: %v", err)
	}

	restored := NewManager(configPath)
	restored.mu.RLock()
	got := restored.cfg
	restored.mu.RUnlock()
	if got != cfg {
		t.Fatalf("restored config = %+v, want %+v", got, cfg)
	}
}

func TestRenderDoesNotContainRawUnsafeAuth(t *testing.T) {
	cfg := control.HAConfig{
		Enabled:           true,
		Mode:              "multicast",
		NodeRole:          "primary",
		Interface:         "eth0",
		SourceIP:          "192.0.2.10",
		VirtualIP:         "192.0.2.1/24",
		VirtualRouterID:   51,
		Priority:          101,
		AdvertIntervalSec: 1,
		AuthPass:          "safe1234",
	}
	if got := render(cfg); got == "" || !strings.Contains(got, "auth_pass safe1234") {
		t.Fatalf("render() did not include safe auth password: %q", got)
	}
}

func TestApplyArgsContract(t *testing.T) {
	cfg := control.HAConfig{
		Enabled: true, Mode: "unicast", NodeRole: "primary", Interface: "eth0",
		SourceIP: "192.0.2.10", PeerIP: "192.0.2.11", VirtualIP: "192.0.2.1/24",
		VirtualRouterID: 51, Priority: 101, AdvertIntervalSec: 1, AuthPass: "safe1234",
	}
	got := applyArgs(cfg)
	// auth_pass is deliberately absent: it travels on stdin so it never shows
	// up in ps / /proc/<pid>/cmdline.
	want := []string{"unicast", "primary", "eth0", "192.0.2.10", "192.0.2.11", "192.0.2.1/24", "51", "101", "1"}
	if len(got) != len(want) {
		t.Fatalf("applyArgs len = %d, want %d (%v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("applyArgs[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestRenderSpecifiesScriptUser(t *testing.T) {
	// enable_script_security makes keepalived run scripts as a non-root user;
	// without an explicit `user` directive keepalived falls back to the
	// keepalived_script user, which does not exist on BlipDNS hosts, so it
	// drops the check script and the track_script reference fails validation.
	cfg := control.HAConfig{
		Enabled:           true,
		Mode:              "unicast",
		NodeRole:          "primary",
		Interface:         "eth0",
		SourceIP:          "192.0.2.10",
		PeerIP:            "192.0.2.11",
		VirtualIP:         "192.0.2.1/24",
		VirtualRouterID:   51,
		Priority:          101,
		AdvertIntervalSec: 1,
	}
	if got := render(cfg); !strings.Contains(got, "user blip") {
		t.Fatalf("render() missing script user directive; keepalived would drop chk_blipd:\n%s", got)
	}
}

// fakeUpdateCtrl implements control.UpdateStatusReporter for testing.
type fakeUpdateCtrl struct {
	running bool
	mu      sync.Mutex
}

func (f *fakeUpdateCtrl) UpdateStatus() control.UpdateStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	return control.UpdateStatus{Running: f.running}
}

func (f *fakeUpdateCtrl) setRunning(v bool) {
	f.mu.Lock()
	f.running = v
	f.mu.Unlock()
}

func TestHAStatusReportsUpdating(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "keepalived.conf")
	mgr := NewManager(configPath)

	// Without an update controller wired, Updating should be false.
	st := mgr.HAStatus()
	if st.Updating {
		t.Fatal("expected Updating=false with no update controller")
	}

	// Wire a fake update controller that is not updating.
	fc := &fakeUpdateCtrl{}
	mgr.SetUpdateController(fc)
	st = mgr.HAStatus()
	if st.Updating {
		t.Fatal("expected Updating=false when update not running")
	}

	// Simulate an in-flight update.
	fc.setRunning(true)
	st = mgr.HAStatus()
	if !st.Updating {
		t.Fatal("expected Updating=true when update is running")
	}

	// Simulate the update completing.
	fc.setRunning(false)
	st = mgr.HAStatus()
	if st.Updating {
		t.Fatal("expected Updating=false after update completed")
	}
}

// The VIP is a DoH identity: configuring HA must hand it to the certificate
// refresher (so both nodes carry a VIP SAN, including the one that only holds
// it after failover), and VirtualIP must expose it as a bare address.
func TestSetHAConfigRefreshesCertAndExposesVIP(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(filepath.Join(dir, "keepalived.conf"))

	if got := m.VirtualIP(); got != "" {
		t.Fatalf("VirtualIP() = %q before configuration, want empty", got)
	}
	calls := 0
	m.SetCertRefresher(func() { calls++ })

	cfg := control.HAConfig{Enabled: false, VirtualIP: "192.0.2.99/24"}
	if err := m.SetHAConfig(cfg); err != nil {
		t.Fatal(err)
	}
	// A disabled config must NOT refresh the certificate: otherwise an
	// authenticated caller could force regeneration (breaking
	// mgmt_cert_fp pins) without enabling HA.
	if calls != 0 {
		t.Errorf("cert refresher called %d times for disabled config, want 0", calls)
	}
	if got := m.VirtualIP(); got != "192.0.2.99" {
		t.Errorf("VirtualIP() = %q, want 192.0.2.99", got)
	}

	// The VIP survives a restart: the refresher's startup path reads it back.
	restored := NewManager(filepath.Join(dir, "keepalived.conf"))
	if got := restored.VirtualIP(); got != "192.0.2.99" {
		t.Errorf("restored VirtualIP() = %q, want 192.0.2.99", got)
	}
}

func TestSetHAConfigRefreshesCertWhenEnabled(t *testing.T) {
	if err := interfaceHasIP("lo", net.ParseIP("127.0.0.1")); err != nil {
		t.Skipf("no loopback interface for enabled-config refresher check: %v", err)
	}
	m := NewManager(filepath.Join(t.TempDir(), "keepalived.conf"))
	calls := 0
	m.SetCertRefresher(func() { calls++ })
	cfg := control.HAConfig{Enabled: true, Mode: "unicast", NodeRole: "primary",
		Interface: "lo", SourceIP: "127.0.0.1", PeerIP: "127.0.0.2",
		VirtualIP: "127.0.0.99/8", VirtualRouterID: 51, Priority: 101,
		AdvertIntervalSec: 1}
	if err := m.SetHAConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Errorf("cert refresher called %d times for enabled config, want 1", calls)
	}
}

// The VRRP password is a LAN-shared secret and argv is world-readable through
// ps and /proc/<pid>/cmdline, so it must never appear in the helper's
// argument list — it travels on stdin instead.
func TestApplyArgsOmitsAuthPass(t *testing.T) {
	cfg := control.HAConfig{
		Enabled: true, Mode: "multicast", NodeRole: "secondary", Interface: "eth0",
		SourceIP: "192.0.2.10", VirtualIP: "192.0.2.1/24",
		VirtualRouterID: 51, Priority: 101, AdvertIntervalSec: 2, AuthPass: "safe1234",
	}
	for i, a := range applyArgs(cfg) {
		if a == cfg.AuthPass {
			t.Fatalf("applyArgs[%d] carries the VRRP password; it must go on stdin", i)
		}
	}
}

// A node whose sudoers predates the HA helper fails the apply with "a password
// is required" plus read-only /run/sudo/ts noise; the error must name the
// actual fix instead of leaving the operator to decode sudo's internals.
func TestExplainSudoDenied(t *testing.T) {
	// Verbatim stderr shape from a node with a stale sudoers: sudo's ticket
	// failure comes first, the actual denial last.
	denied := errors.New("/usr/bin/sudo: sudo: unable to mkdir /run/sudo/ts: Read-only file system sudo: /run/sudo/ts: Read-only file system sudo: a password is required: exit status 1")
	got := explainSudoDenied(denied)
	if !errors.Is(got, denied) {
		t.Fatalf("explainSudoDenied() lost the cause: %v", got)
	}
	if !strings.Contains(got.Error(), applyHelperPath) || !strings.Contains(got.Error(), "install-blipd.sh") {
		t.Fatalf("explainSudoDenied() hint is not actionable: %v", got)
	}

	// Different sudo failures keep their original text.
	other := errors.New("/usr/bin/sudo: exit status 1")
	if got := explainSudoDenied(other); got != other {
		t.Fatalf("explainSudoDenied() rewrote unrelated error: %v", got)
	}
	for _, msg := range []string{
		"sudo: a password is required: exit status 1",
		"sudo: blip is not in the sudoers file.  This incident will be reported.",
	} {
		if got := explainSudoDenied(errors.New(msg)); !strings.Contains(got.Error(), "NOPASSWD") {
			t.Fatalf("explainSudoDenied(%q) did not annotate: %v", msg, got)
		}
	}
	if got := explainSudoDenied(nil); got != nil {
		t.Fatalf("explainSudoDenied(nil) = %v, want nil", got)
	}
}
