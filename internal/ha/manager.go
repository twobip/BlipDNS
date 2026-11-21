// Package ha manages a narrowly scoped, LAN-focused keepalived configuration.
package ha

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/twobip/BlipDNS/internal/control"
)

const (
	// Keepalived reads a root-owned config. The service user cannot write it:
	// ApplyHA hands structured fields to the root helper, which validates them
	// and renders the fixed template itself. This closes the service→root path
	// where a compromised blipd could inject vrrp_script/notify_* commands.
	defaultConfigPath = "/etc/keepalived/keepalived.conf"
	defaultStatePath  = "/var/lib/blipd/ha.json"
	// applyHelperPath is the root-owned helper installed by install-blipd.sh.
	applyHelperPath = "/usr/local/sbin/blipd-keepalived"
)

var (
	interfacePattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,32}$`)
	rolePattern      = regexp.MustCompile(`^(primary|secondary)$`)
	authPassPattern  = regexp.MustCompile(`^[A-Za-z0-9]{1,8}$`)
)

// Manager implements control.HAController for the local host.
type Manager struct {
	mu        sync.RWMutex
	opMu      sync.Mutex
	cfg       control.HAConfig
	path      string
	statePath string
	lastError string
	// updateController is checked by HAStatus() to report whether the local
	// node is mid-self-update; nil-safe (no update controller wired).
	updateController control.UpdateStatusReporter
	// certRefresher, when set, re-derives the DoH certificate after the HA
	// config changes (the VIP is a name the cert must cover). Nil-safe.
	certRefresher func()
	// cachedStatus caches the last HAStatus briefly so concurrent dashboard
	// polls do not spawn a systemctl storm; guarded by mu.
	cachedStatus control.HAStatus
	cachedAt     time.Time
}

// NewManager creates a manager using the default persistent state path only
// when the caller supplies one through NewManagerWithState. It is retained for
// API compatibility and is useful for API-only/test callers.
func NewManager(path string) *Manager {
	return NewManagerWithState(path, "")
}

// NewManagerWithState creates a manager and restores its node-local HA
// configuration from statePath. The state file is separate from the adoption
// state file; if statePath is empty, a default under /var/lib/blipd is used.
func NewManagerWithState(path, adoptionStatePath string) *Manager {
	if path == "" {
		path = defaultConfigPath
	}
	statePath := defaultStatePath
	if adoptionStatePath != "" {
		statePath = filepath.Join(filepath.Dir(adoptionStatePath), "ha.json")
	} else if path != defaultConfigPath {
		// A non-default config path is commonly used by tests or an explicitly
		// sandboxed deployment; keep its state beside that config.
		statePath = path + ".state"
	}
	m := &Manager{path: path, statePath: statePath}
	m.loadState()
	return m
}

func (m *Manager) SetHAConfig(cfg control.HAConfig) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if err := validate(cfg); err != nil {
		return err
	}
	if err := m.persistState(cfg); err != nil {
		return fmt.Errorf("save high availability configuration: %w", err)
	}
	m.mu.Lock()
	prevVIP := m.cfg.VirtualIP
	m.cfg = cfg
	m.lastError = ""
	// Config changed: drop the cached HAStatus so the next read recomputes.
	m.cachedAt = time.Time{}
	refresh := m.certRefresher
	m.mu.Unlock()
	// The VIP is a DoH identity this node now serves, so the certificate must
	// cover it — including on the node that never holds it until failover.
	// Refresh only when the VIP identity actually changed: every regeneration
	// changes the served fingerprint (pinning DoS) and rewrites key files.
	// Never refresh for a disabled config: an authenticated caller could
	// otherwise force cert regeneration (breaking mgmt_cert_fp pins) without
	// enabling HA.
	if refresh != nil && cfg.Enabled && cfg.VirtualIP != prevVIP {
		refresh()
	}
	return nil
}

// SetCertRefresher registers a callback run whenever the node-local HA
// configuration changes, so the DoH certificate can be re-derived for the VIP
// without a restart.
func (m *Manager) SetCertRefresher(fn func()) {
	m.mu.Lock()
	m.certRefresher = fn
	m.mu.Unlock()
}

// VirtualIP returns the configured VIP as a bare address ("" when unset), for
// callers that must include it in a certificate's SANs.
func (m *Manager) VirtualIP() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ip, _, err := net.ParseCIDR(m.cfg.VirtualIP)
	if err != nil {
		return ""
	}
	return ip.String()
}

func (m *Manager) HAStatus() control.HAStatus {
	m.mu.RLock()
	cfg, path, lastErr := m.cfg, m.path, m.lastError
	cached, cachedAt := m.cachedStatus, m.cachedAt
	m.mu.RUnlock()
	// Cache briefly (5s) so concurrent dashboard polls do not spawn a
	// systemctl storm. Refresh the live Updating bit on the cached copy.
	if !cachedAt.IsZero() && time.Since(cachedAt) < 5*time.Second {
		cached.Updating = m.isUpdating()
		cached.LastError = lastErr
		return cached
	}
	_, statErr := os.Stat(path)
	installed := commandAvailable("keepalived")
	active := installed && commandSucceeds("systemctl", "is-active", "--quiet", "keepalived")
	vipOwned := false
	if ip, _, err := net.ParseCIDR(cfg.VirtualIP); err == nil {
		vipOwned = hostOwnsIP(ip)
	}
	state := "DISABLED"
	if active {
		state = "BACKUP"
		if vipOwned {
			state = "MASTER"
		}
	} else if cfg.Enabled {
		state = "FAULT"
	}
	msg := ""
	if cfg.Enabled && !installed {
		msg = "keepalived is not installed"
	} else if cfg.Enabled && statErr != nil {
		msg = "keepalived configuration has not been applied"
	}
	st := control.HAStatus{
		Installed:  installed,
		Configured: statErr == nil,
		Active:     active,
		VIPOwned:   vipOwned,
		State:      state,
		Message:    msg,
		LastError:  lastErr,
		Updating:   m.isUpdating(),
		VRRPAuth:   cfg.AuthPass != "",
	}
	m.mu.Lock()
	m.cachedStatus = st
	m.cachedAt = time.Now()
	m.mu.Unlock()
	return st
}

// isUpdating reports whether the local node's update controller has a
// self-update in flight. Returns false if no update controller is wired.
func (m *Manager) isUpdating() bool {
	m.mu.RLock()
	c := m.updateController
	m.mu.RUnlock()
	if c == nil {
		return false
	}
	return c.UpdateStatus().Running
}

// SetUpdateController wires the local update manager so HAStatus() can report
// whether the node is mid-self-update. Safe to call at any time.
func (m *Manager) SetUpdateController(c control.UpdateStatusReporter) {
	m.mu.Lock()
	m.updateController = c
	m.mu.Unlock()
}

// ValidateHA validates fields, the selected local interface/address, and the
// rendered keepalived configuration with keepalived's own parser. It never
// writes the live config or starts a service.
func (m *Manager) ValidateHA() error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.RLock()
	cfg := m.cfg
	m.mu.RUnlock()
	if err := validate(cfg); err != nil {
		return err
	}
	if !cfg.Enabled {
		return nil
	}
	if !commandAvailable("keepalived") {
		return fmt.Errorf("keepalived is not installed; install it first")
	}
	// The root helper and its NOPASSWD grant come from install-blipd.sh, not
	// from a self-update (which replaces only the blipd binary). Fail here so
	// the controller refuses the whole cluster push instead of applying the
	// healthy node and reporting a partial apply.
	if err := ensureHelperInstalled(); err != nil {
		return err
	}
	return m.validateRendered(cfg)
}

func (m *Manager) ApplyHA() error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.RLock()
	cfg, path := m.cfg, m.path
	m.mu.RUnlock()
	if err := validate(cfg); err != nil {
		return err
	}
	if !cfg.Enabled {
		return fmt.Errorf("disabling keepalived is intentionally not performed through the API; stop it with the host service manager")
	}
	if !commandAvailable("keepalived") {
		return fmt.Errorf("keepalived is not installed; install it first")
	}
	if err := ensureHelperInstalled(); err != nil {
		m.recordError(err)
		return err
	}
	if err := m.validateRendered(cfg); err != nil {
		m.recordError(err)
		return err
	}
	// Unauthenticated VRRP lets any LAN host forge advertisements and
	// seize the VIP: warn loudly, but keep existing valid configs working.
	if cfg.AuthPass == "" {
		log.Printf("ha: WARNING: applying VRRP without advertisement authentication; any host on the LAN can seize %s", cfg.VirtualIP)
	}
	// Apply through the root helper: it validates every field and renders the
	// fixed keepalived template itself. The service never writes a config that
	// keepalived will execute as root.
	if err := applyKeepalived(cfg); err != nil {
		m.recordError(err)
		return fmt.Errorf("apply keepalived configuration: %w", err)
	}
	m.clearError()
	log.Printf("ha: keepalived configuration applied (path %s)", path)
	return nil
}

func (m *Manager) DisableHA() error {
	return fmt.Errorf("disabling keepalived is intentionally not performed through the API; stop it with the host service manager")
}

func validate(cfg control.HAConfig) error {
	if !cfg.Enabled {
		return nil
	}
	if cfg.Mode != "unicast" && cfg.Mode != "multicast" {
		return fmt.Errorf("mode must be unicast or multicast")
	}
	if !rolePattern.MatchString(cfg.NodeRole) {
		return fmt.Errorf("node_role must be primary or secondary")
	}
	if !interfacePattern.MatchString(cfg.Interface) {
		return fmt.Errorf("invalid network interface")
	}
	if cfg.AuthPass != "" && !authPassPattern.MatchString(cfg.AuthPass) {
		return fmt.Errorf("auth_pass must be 1-8 letters or numbers")
	}
	if net.ParseIP(cfg.SourceIP) == nil {
		return fmt.Errorf("source_ip must be an IP address")
	}
	if cfg.Mode == "unicast" && net.ParseIP(cfg.PeerIP) == nil {
		return fmt.Errorf("peer_ip must be an IP address in unicast mode")
	}
	vip, network, err := net.ParseCIDR(cfg.VirtualIP)
	if err != nil || vip == nil || network == nil {
		return fmt.Errorf("virtual_ip must be an IP address with CIDR prefix")
	}
	source := net.ParseIP(cfg.SourceIP)
	if source == nil || source.To4() != nil != (vip.To4() != nil) {
		return fmt.Errorf("source_ip and virtual_ip must use the same address family")
	}
	if !network.Contains(source) {
		return fmt.Errorf("source_ip must be on the virtual IP network")
	}
	if cfg.Mode == "unicast" {
		peer := net.ParseIP(cfg.PeerIP)
		if peer == nil || peer.To4() != nil != (vip.To4() != nil) {
			return fmt.Errorf("peer_ip and virtual_ip must use the same address family")
		}
		if !network.Contains(peer) {
			return fmt.Errorf("peer_ip must be on the virtual IP network")
		}
		if peer.Equal(source) {
			return fmt.Errorf("peer_ip must differ from source_ip")
		}
	}
	if err := interfaceHasIP(cfg.Interface, source); err != nil {
		return err
	}
	if cfg.VirtualRouterID < 1 || cfg.VirtualRouterID > 255 {
		return fmt.Errorf("virtual_router_id must be between 1 and 255")
	}
	if cfg.Priority < 1 || cfg.Priority > 254 {
		return fmt.Errorf("priority must be between 1 and 254")
	}
	if cfg.AdvertIntervalSec < 1 || cfg.AdvertIntervalSec > 60 {
		return fmt.Errorf("advert_interval_sec must be between 1 and 60")
	}
	return nil
}

func interfaceHasIP(name string, want net.IP) error {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return fmt.Errorf("network interface %q was not found", name)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return fmt.Errorf("read addresses for interface %q: %w", name, err)
	}
	for _, addr := range addrs {
		var ip net.IP
		switch a := addr.(type) {
		case *net.IPNet:
			ip = a.IP
		case *net.IPAddr:
			ip = a.IP
		}
		if ip != nil && ip.Equal(want) {
			return nil
		}
	}
	return fmt.Errorf("source_ip %s is not assigned to interface %q", want, name)
}

func (m *Manager) validateRendered(cfg control.HAConfig) error {
	// The live config is root-owned under /etc/keepalived, which the service
	// cannot write. Validate a throwaway copy in the system temp dir instead.
	tmp, err := os.CreateTemp("", ".keepalived-validate-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(render(cfg)); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := runCommand("keepalived", "-t", "-f", name); err != nil {
		return fmt.Errorf("keepalived configuration validation failed: %w", err)
	}
	return nil
}

// applyArgs renders cfg into the fixed positional contract understood by
// scripts/blipd-keepalived.sh. Keep this in sync with that helper: it is the
// trust boundary that prevents a compromised service from writing a raw
// keepalived config.
//
// The VRRP password is deliberately NOT part of the argument list: argv is
// world-readable via /proc/<pid>/cmdline and shows up in process listings, so
// it travels on stdin instead (see applyKeepalived).
func applyArgs(cfg control.HAConfig) []string {
	peer := cfg.PeerIP
	if cfg.Mode != "unicast" {
		// render() ignores peer_ip outside unicast mode; the helper rejects a
		// non-empty peer there, so keep the two paths consistent.
		peer = ""
	}
	return []string{
		cfg.Mode,
		cfg.NodeRole,
		cfg.Interface,
		cfg.SourceIP,
		peer,
		cfg.VirtualIP,
		strconv.Itoa(cfg.VirtualRouterID),
		strconv.Itoa(cfg.Priority),
		strconv.Itoa(cfg.AdvertIntervalSec),
	}
}

// applyKeepalived hands the structured config to the root helper, with the
// VRRP password on stdin so it never appears in argv (ps, /proc/*/cmdline,
// process accounting). A helper installed before this change only understands
// the legacy 10-argument form, and blipd's self-update replaces the binary
// before the installer refreshes helpers, so fall back once to keep HA working
// until the operator re-runs the installer.
func applyKeepalived(cfg control.HAConfig) error {
	args := applyArgs(cfg)
	err := runCommandInput(cfg.AuthPass+"\n", "/usr/bin/sudo", append([]string{"-n", applyHelperPath}, args...)...)
	if err == nil {
		return nil
	}
	if !strings.Contains(err.Error(), "usage: blipd-keepalived") {
		return explainSudoDenied(err)
	}
	log.Printf("ha: WARNING: %s predates stdin secret passing; falling back to legacy argv (auth_pass visible in ps). Re-run the BlipDNS installer to move it off the command line.", applyHelperPath)
	legacy := append(append([]string{}, args...), cfg.AuthPass)
	return explainSudoDenied(runCommand("/usr/bin/sudo", append([]string{"-n", applyHelperPath}, legacy...)...))
}

// ensureHelperInstalled reports a missing root helper before sudo can turn it
// into an opaque `a password is required`. sudo reports a NOPASSWD mismatch
// that way for a nonexistent helper too, so the file has to be checked here.
func ensureHelperInstalled() error {
	if fi, err := os.Stat(applyHelperPath); err == nil && fi.Mode().IsRegular() {
		return nil
	}
	return fmt.Errorf("the root HA helper %s is missing on this node; re-run scripts/install-blipd.sh on it — a self-update replaces only the blipd binary — then retry", applyHelperPath)
}

// sudoGrantDeniedMarkers are the sudo diagnostics that mean "no NOPASSWD rule
// matched this invocation". sudo only opens its timestamp file after deciding a
// password is needed, so the `unable to mkdir /run/sudo/ts: Read-only file
// system` noise that follows (blipd runs with ProtectSystem=strict, where /run
// is read-only) is a symptom, not the cause.
var sudoGrantDeniedMarkers = []string{
	"a password is required",
	"is not in the sudoers file",
	"is not allowed to execute",
	"no askpass program specified",
}

// explainSudoDenied annotates a sudo failure with the operator fix: only
// install-blipd.sh writes the helper and /etc/sudoers.d/blipd-keepalived, so a
// node installed before the helper existed keeps failing HA apply after a
// self-update with no hint about why.
func explainSudoDenied(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	for _, marker := range sudoGrantDeniedMarkers {
		if strings.Contains(msg, marker) {
			return fmt.Errorf("%w (hint: sudo on this node has no NOPASSWD entry for %s — /etc/sudoers.d/blipd-keepalived is missing or overridden; re-run scripts/install-blipd.sh on this node, then retry)", err, applyHelperPath)
		}
	}
	return err
}

func render(cfg control.HAConfig) string {
	state := "BACKUP"
	if cfg.NodeRole == "primary" {
		state = "MASTER"
	}
	var b strings.Builder
	b.WriteString("global_defs {\n    router_id blipd-ha\n    enable_script_security\n}\n\n")
	b.WriteString("vrrp_script chk_blipd {\n    script \"/usr/bin/systemctl is-active --quiet blipd\"\n    user blip\n    interval 2\n    fall 2\n    rise 2\n    weight -20\n}\n\n")
	fmt.Fprintf(&b, "vrrp_instance BLIPDNS {\n    state %s\n    interface %s\n    virtual_router_id %d\n    priority %d\n    advert_int %d\n", state, cfg.Interface, cfg.VirtualRouterID, cfg.Priority, cfg.AdvertIntervalSec)
	if cfg.Mode == "unicast" {
		fmt.Fprintf(&b, "    unicast_src_ip %s\n    unicast_peer {\n        %s\n    }\n", cfg.SourceIP, cfg.PeerIP)
	}
	if cfg.AuthPass != "" {
		fmt.Fprintf(&b, "    authentication {\n        auth_type PASS\n        auth_pass %s\n    }\n", cfg.AuthPass)
	}
	fmt.Fprintf(&b, "    virtual_ipaddress {\n        %s dev %s\n    }\n    track_script {\n        chk_blipd\n    }\n}\n", cfg.VirtualIP, cfg.Interface)
	return b.String()
}

func (m *Manager) loadState() {
	if m.statePath == "" {
		return
	}
	b, err := os.ReadFile(m.statePath)
	if err != nil {
		return
	}
	// ha.json holds the VRRP auth password: warn when it is group/world
	// readable so a loose restore does not silently leak it.
	if fi, serr := os.Stat(m.statePath); serr == nil && fi.Mode().Perm()&0o077 != 0 {
		log.Printf("ha: warning: %s is group/world readable (mode %04o); run chmod 0600", m.statePath, fi.Mode().Perm())
	}
	var cfg control.HAConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return
	}
	if err := validateStoredConfig(cfg); err != nil {
		return
	}
	m.cfg = cfg
}

func validateStoredConfig(cfg control.HAConfig) error {
	if !cfg.Enabled {
		return nil
	}
	// Stored state can be loaded before the host's interface is available during
	// boot, so validate syntax and ranges here; runtime ValidateHA checks the
	// actual interface/address assignment.
	if cfg.Mode != "unicast" && cfg.Mode != "multicast" {
		return fmt.Errorf("invalid mode")
	}
	if !rolePattern.MatchString(cfg.NodeRole) || !interfacePattern.MatchString(cfg.Interface) {
		return fmt.Errorf("invalid node role or interface")
	}
	if net.ParseIP(cfg.SourceIP) == nil {
		return fmt.Errorf("invalid source address")
	}
	if _, _, err := net.ParseCIDR(cfg.VirtualIP); err != nil {
		return fmt.Errorf("invalid virtual address")
	}
	if cfg.Mode == "unicast" && net.ParseIP(cfg.PeerIP) == nil {
		return fmt.Errorf("invalid peer")
	}
	if cfg.VirtualRouterID < 1 || cfg.VirtualRouterID > 255 || cfg.Priority < 1 || cfg.Priority > 254 || cfg.AdvertIntervalSec < 1 || cfg.AdvertIntervalSec > 60 {
		return fmt.Errorf("invalid VRRP range")
	}
	if cfg.AuthPass != "" && !authPassPattern.MatchString(cfg.AuthPass) {
		return fmt.Errorf("invalid auth pass")
	}
	return nil
}

func (m *Manager) persistState(cfg control.HAConfig) error {
	if m.statePath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(m.statePath), 0750); err != nil {
		return err
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(m.statePath), ".ha-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, m.statePath)
}

func (m *Manager) recordError(err error) {
	m.mu.Lock()
	m.lastError = err.Error()
	m.cachedAt = time.Time{}
	m.mu.Unlock()
}
func (m *Manager) clearError() {
	m.mu.Lock()
	m.lastError = ""
	m.cachedAt = time.Time{}
	m.mu.Unlock()
}
func commandAvailable(name string) bool { _, err := exec.LookPath(name); return err == nil }
func commandSucceeds(name string, args ...string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).Run() == nil
}
func runCommand(name string, args ...string) error {
	return runCommandInput("", name, args...)
}

// runCommandInput is runCommand with a stdin payload. Used for secrets that
// must not appear in argv.
func runCommandInput(stdin string, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("%s: timeout after 10s: %w", name, ctx.Err())
	}
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%s: %s: %w", name, msg, err)
		}
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func hostOwnsIP(ip net.IP) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		var candidate net.IP
		switch a := addr.(type) {
		case *net.IPNet:
			candidate = a.IP
		case *net.IPAddr:
			candidate = a.IP
		}
		if candidate != nil && candidate.Equal(ip) {
			return true
		}
	}
	return false
}
