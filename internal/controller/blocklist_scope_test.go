package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/twobip/BlipDNS/internal/control"
	"gopkg.in/yaml.v3"
)

func TestBlocklistScopeAPI(t *testing.T) {
	sr := &blocklistScopeRec{}
	srv := fakeBlipdWithRec(t, "t", "", &control.HealthResponse{OK: true}, &control.StatsResponse{}, &control.ListResponse{}, nil, nil, sr)
	defer srv.Close()

	cfgPath := filepath.Join(t.TempDir(), "blipc.yaml")
	fleet := NewFleet(cfgPath)
	addReconcileInstance(t, fleet, srv.URL)
	s := NewServer("admin", "secret", fleet, nil)
	c := newAuthedClient(t, s)

	do := func(method, path, body string) (*http.Response, []byte) {
		t.Helper()
		var rd *bytes.Reader
		if body == "" {
			rd = bytes.NewReader(nil)
		} else {
			rd = bytes.NewReader([]byte(body))
		}
		req, _ := http.NewRequest(method, path, rd)
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp, buf.Bytes()
	}

	want := control.BlocklistScope{Mode: control.BlocklistScopeGroups, Groups: []string{"kids"}}
	body, _ := json.Marshal(control.SetBlocklistScopeRequest{Scope: want})
	resp, raw := do(http.MethodPut, "/api/blocklist/scope", string(body))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT status = %d, body=%s", resp.StatusCode, raw)
	}
	if got := fleet.BlocklistScope(); got.Mode != want.Mode || len(got.Groups) != 1 || got.Groups[0] != "kids" {
		t.Fatalf("fleet scope = %+v, want %+v", got, want)
	}
	if got := sr.snapshot(); got.Mode != want.Mode || len(got.Groups) != 1 || got.Groups[0] != "kids" {
		t.Fatalf("instance scope = %+v, want %+v", got, want)
	}

	onDisk, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		BlocklistScope control.BlocklistScope `yaml:"blocklist_scope"`
	}
	if err := yaml.Unmarshal(onDisk, &cfg); err != nil {
		t.Fatalf("controller.yaml: %v", err)
	}
	if cfg.BlocklistScope.Mode != want.Mode || len(cfg.BlocklistScope.Groups) != 1 || cfg.BlocklistScope.Groups[0] != "kids" {
		t.Fatalf("persisted scope = %+v, want %+v", cfg.BlocklistScope, want)
	}

	resp, raw = do(http.MethodGet, "/api/blocklist?limit=10", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/blocklist status = %d", resp.StatusCode)
	}
	var bl struct {
		Scope control.BlocklistScope `json:"scope"`
	}
	if err := json.Unmarshal(raw, &bl); err != nil {
		t.Fatal(err)
	}
	if bl.Scope.Mode != want.Mode || len(bl.Scope.Groups) != 1 || bl.Scope.Groups[0] != "kids" {
		t.Fatalf("GET /api/blocklist scope = %+v, want %+v", bl.Scope, want)
	}

	resp, raw = do(http.MethodGet, "/api/blocklist/scope", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET scope status = %d", resp.StatusCode)
	}
	var sc struct {
		Scope control.BlocklistScope `json:"scope"`
	}
	if err := json.Unmarshal(raw, &sc); err != nil {
		t.Fatal(err)
	}
	if sc.Scope.Mode != want.Mode || len(sc.Scope.Groups) != 1 || sc.Scope.Groups[0] != "kids" {
		t.Fatalf("GET scope = %+v, want %+v", sc.Scope, want)
	}

	resp, raw = do(http.MethodPut, "/api/blocklist/scope", `{"scope":{"mode":"bogus"}}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid PUT status = %d, want 400 (body=%s)", resp.StatusCode, raw)
	}
	if got := fleet.BlocklistScope(); got.Mode != want.Mode || len(got.Groups) != 1 || got.Groups[0] != "kids" {
		t.Fatalf("rejected push changed scope to %+v", got)
	}
	if got := sr.snapshot(); got.Mode != want.Mode || len(got.Groups) != 1 || got.Groups[0] != "kids" {
		t.Fatalf("rejected push changed instance scope to %+v", got)
	}
}

func TestMaybePushBlocklistScopeReconcilesRestart(t *testing.T) {
	sr := &blocklistScopeRec{}
	srv := fakeBlipdWithRec(t, "t", "", &control.HealthResponse{OK: true}, &control.StatsResponse{}, &control.ListResponse{}, nil, nil, sr)
	defer srv.Close()

	fleet := NewFleet("")
	fleet.SetBlocklistScopeDefault(control.BlocklistScope{Mode: control.BlocklistScopeAllGroups})
	inst := addReconcileInstance(t, fleet, srv.URL)
	ctx := context.Background()

	// Simulate a restart: the instance reports the default all-devices scope.
	fleet.maybePushBlocklistScope(ctx, inst, &control.StatsResponse{BlocklistScopeHash: control.BlocklistScopeHash(control.BlocklistScope{})})
	if got := sr.snapshot(); got.Mode != control.BlocklistScopeAllGroups {
		t.Fatalf("reconciled scope = %+v, want all_groups", got)
	}
	if n := sr.callCount(); n != 1 {
		t.Fatalf("reconcile pushes = %d, want 1", n)
	}

	// Matching hash stays quiet.
	fleet.maybePushBlocklistScope(ctx, inst, &control.StatsResponse{
		BlocklistScopeHash: control.BlocklistScopeHash(control.BlocklistScope{Mode: control.BlocklistScopeAllGroups}),
	})
	if n := sr.callCount(); n != 1 {
		t.Fatalf("in-sync reconcile pushes = %d, want 1", n)
	}
}

func TestMaybePushBlocklistScopeBacksOffOldBlipd(t *testing.T) {
	sr := &blocklistScopeRec{unsupported: true}
	srv := fakeBlipdWithRec(t, "t", "", &control.HealthResponse{OK: true}, &control.StatsResponse{}, &control.ListResponse{}, nil, nil, sr)
	defer srv.Close()

	fleet := NewFleet("")
	fleet.SetBlocklistScopeDefault(control.BlocklistScope{Mode: control.BlocklistScopeAllGroups})
	inst := addReconcileInstance(t, fleet, srv.URL)
	ctx := context.Background()

	fleet.maybePushBlocklistScope(ctx, inst, &control.StatsResponse{BlocklistScopeHash: 0})
	if got := sr.putCount(); got != 1 {
		t.Fatalf("first reconcile attempts = %d, want 1", got)
	}
	inst.mu.RLock()
	retry := inst.scopeRetryAfter
	inst.mu.RUnlock()
	if !retry.After(fleet.now()) {
		t.Fatalf("404 did not arm scopeRetryAfter, got %v", retry)
	}
	fleet.maybePushBlocklistScope(ctx, inst, &control.StatsResponse{BlocklistScopeHash: 0})
	if got := sr.putCount(); got != 1 {
		t.Fatalf("404 was retried before backoff: attempts = %d, want 1", got)
	}

	// Retry after the backoff window and a successful push clears the flag.
	sr.mu.Lock()
	sr.unsupported = false
	sr.mu.Unlock()
	inst.mu.Lock()
	inst.scopeRetryAfter = fleet.now().Add(-time.Second)
	inst.mu.Unlock()
	fleet.maybePushBlocklistScope(ctx, inst, &control.StatsResponse{BlocklistScopeHash: 0})
	if got := sr.putCount(); got != 2 {
		t.Fatalf("post-backoff attempts = %d, want 2", got)
	}
	if got := sr.snapshot(); got.Mode != control.BlocklistScopeAllGroups {
		t.Fatalf("post-backoff scope = %+v, want all_groups", got)
	}
	inst.mu.RLock()
	retry = inst.scopeRetryAfter
	inst.mu.RUnlock()
	if !retry.IsZero() {
		t.Errorf("successful push left scopeRetryAfter = %v", retry)
	}
}

func TestBlocklistScopeInvalidSeedSkipsPush(t *testing.T) {
	sr := &blocklistScopeRec{}
	srv := fakeBlipdWithRec(t, "t", "", &control.HealthResponse{OK: true}, &control.StatsResponse{}, &control.ListResponse{}, nil, nil, sr)
	defer srv.Close()

	fleet := NewFleet("")
	fleet.SetBlocklistScopeDefault(control.BlocklistScope{Mode: "bogus"})
	inst := addReconcileInstance(t, fleet, srv.URL)
	ctx := context.Background()
	fleet.maybePushBlocklistScope(ctx, inst, &control.StatsResponse{BlocklistScopeHash: 0})
	if got := sr.putCount(); got != 0 {
		t.Fatalf("invalid startup scope was pushed %d time(s)", got)
	}
	// A valid UI save clears the invalid seed and pushes.
	if _, err := fleet.SetBlocklistScope(ctx, control.BlocklistScope{Mode: control.BlocklistScopeAllGroups}); err != nil {
		t.Fatal(err)
	}
	if got := sr.snapshot(); got.Mode != control.BlocklistScopeAllGroups {
		t.Fatalf("valid save pushed scope = %+v, want all_groups", got)
	}
}

func TestBlocklistScopePersistFailureRollsBack(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	fleet := NewFleet(filepath.Join(blocker, "blipc.yaml"))
	fleet.SetBlocklistScopeDefault(control.BlocklistScope{Mode: control.BlocklistScopeAllDevices})
	if _, err := fleet.SetBlocklistScope(context.Background(), control.BlocklistScope{Mode: control.BlocklistScopeAllGroups}); err == nil {
		t.Fatal("SetBlocklistScope succeeded despite unwritable config path")
	}
	if got := fleet.BlocklistScope(); got.Mode != control.BlocklistScopeAllDevices {
		t.Fatalf("failed persist left scope = %+v, want previous all_devices", got)
	}
}

func TestBlocklistScopeDefaultOmittedFromConfig(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "blipc.yaml")
	fleet := NewFleet(cfgPath)
	fleet.SetBlocklistScopeDefault(control.BlocklistScope{})
	if err := fleet.persist("test"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]interface{}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg["blocklist_scope"]; ok {
		t.Fatalf("default scope was persisted into controller.yaml: %s", raw)
	}
}

func TestMaybePushBlocklistScopeSkipsOldBlipdForDefault(t *testing.T) {
	sr := &blocklistScopeRec{unsupported: true}
	srv := fakeBlipdWithRec(t, "t", "", &control.HealthResponse{OK: true}, &control.StatsResponse{}, &control.ListResponse{}, nil, nil, sr)
	defer srv.Close()

	fleet := NewFleet("")
	fleet.SetBlocklistScopeDefault(control.BlocklistScope{})
	inst := addReconcileInstance(t, fleet, srv.URL)
	fleet.maybePushBlocklistScope(context.Background(), inst, &control.StatsResponse{BlocklistScopeHash: 0})
	if got := sr.putCount(); got != 0 {
		t.Fatalf("default scope attempted %d push(es) to a legacy blipd, want 0", got)
	}
}

func TestPushBlocklistScopeBacksOff404OnSave(t *testing.T) {
	sr := &blocklistScopeRec{unsupported: true}
	srv := fakeBlipdWithRec(t, "t", "", &control.HealthResponse{OK: true}, &control.StatsResponse{}, &control.ListResponse{}, nil, nil, sr)
	defer srv.Close()

	fleet := NewFleet(filepath.Join(t.TempDir(), "blipc.yaml"))
	inst := addReconcileInstance(t, fleet, srv.URL)
	if _, err := fleet.SetBlocklistScope(context.Background(), control.BlocklistScope{Mode: control.BlocklistScopeAllGroups}); err != nil {
		t.Fatal(err)
	}
	if got := sr.putCount(); got != 1 {
		t.Fatalf("save push attempts = %d, want 1", got)
	}
	inst.mu.RLock()
	retry := inst.scopeRetryAfter
	inst.mu.RUnlock()
	if !retry.After(fleet.now()) {
		t.Fatalf("404 on save did not arm scopeRetryAfter, got %v", retry)
	}
}

func TestBlocklistScopeAPIReportsInvalidSeed(t *testing.T) {
	sr := &blocklistScopeRec{}
	srv := fakeBlipdWithRec(t, "t", "", &control.HealthResponse{OK: true}, &control.StatsResponse{}, &control.ListResponse{}, nil, nil, sr)
	defer srv.Close()
	fleet := NewFleet(filepath.Join(t.TempDir(), "blipc.yaml"))
	fleet.SetBlocklistScopeDefault(control.BlocklistScope{Mode: "bogus"})
	addReconcileInstance(t, fleet, srv.URL)
	s := NewServer("admin", "secret", fleet, nil)
	c := newAuthedClient(t, s)
	resp, err := c.Get("/api/blocklist?limit=1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body struct {
		ScopeInvalid bool `json:"scope_invalid"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if !body.ScopeInvalid {
		t.Fatal("GET /api/blocklist missing scope_invalid=true for an invalid startup scope")
	}
}
