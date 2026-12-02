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

func sampleClientGroups() []control.ClientGroup {
	return []control.ClientGroup{
		{
			ID:       "lan",
			Name:     "LAN clients",
			Networks: []string{"192.168.1.0/24"},
			Clients:  []string{"kids-tablet"},
			Records: []control.RecordEntry{
				{Domain: "nas.lan", Type: "A", Value: "192.168.1.10", TTL: 60},
				{Domain: "*.corp.lan", Type: "A", Value: "192.168.1.50"},
			},
		},
		{
			ID:       "guest",
			Name:     "Guest WiFi",
			Networks: []string{"192.168.50.0/24"},
			Records:  []control.RecordEntry{{Domain: "nas.lan", Type: "A", Value: "203.0.113.10"}},
		},
	}
}

// addReconcileInstance inserts a bare instance without starting the poll/watch
// loops, so these tests drive maybePush* directly and never race an in-flight
// background push against their counters.
func addReconcileInstance(t *testing.T, f *Fleet, url string) *Instance {
	t.Helper()
	inst := &Instance{
		Config: InstanceConfig{ID: "a", URL: url, Token: "t"},
		client: control.NewClient(url, "t"),
		fleet:  f,
		last:   f.now(),
	}
	f.mu.Lock()
	f.instances[inst.Config.ID] = inst
	f.mu.Unlock()
	return inst
}

func groupsEqual(a, b []control.ClientGroup) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ID != b[i].ID || a[i].Name != b[i].Name || len(a[i].Records) != len(b[i].Records) {
			return false
		}
		if len(a[i].Networks) != len(b[i].Networks) || len(a[i].Clients) != len(b[i].Clients) {
			return false
		}
		for j := range a[i].Clients {
			if a[i].Clients[j] != b[i].Clients[j] {
				return false
			}
		}
		for j := range a[i].Networks {
			if a[i].Networks[j] != b[i].Networks[j] {
				return false
			}
		}
		for j := range a[i].Records {
			if a[i].Records[j] != b[i].Records[j] {
				return false
			}
		}
	}
	return true
}

// TestClientGroupsAPI covers the controller-side API: PUT validates and
// persists, pushes to every adopted instance, GET reads back, and DELETE
// clears.
func TestClientGroupsAPI(t *testing.T) {
	gr := &groupsRec{}
	srv := fakeBlipdWithRec(t, "t", "", &control.HealthResponse{OK: true}, &control.StatsResponse{}, &control.ListResponse{}, nil, nil, gr)
	defer srv.Close()

	cfgPath := filepath.Join(t.TempDir(), "blipc.yaml")
	fleet := NewFleet(cfgPath)
	addReconcileInstance(t, fleet, srv.URL)
	s := NewServer("admin", "secret", fleet, nil)
	c := newAuthedClient(t, s)

	do := func(method, body string) (*http.Response, []byte) {
		t.Helper()
		var rd *bytes.Reader
		if body == "" {
			rd = bytes.NewReader(nil)
		} else {
			rd = bytes.NewReader([]byte(body))
		}
		req, _ := http.NewRequest(method, "/api/client-groups", rd)
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(resp.Body); err != nil {
			t.Fatal(err)
		}
		return resp, buf.Bytes()
	}

	groups := sampleClientGroups()
	body, _ := json.Marshal(map[string]interface{}{"groups": groups})
	resp, raw := do(http.MethodPut, string(body))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT status = %d, body=%s", resp.StatusCode, raw)
	}

	// Persisted fleet-wide, including each group's records.
	onDisk, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		ClientGroups []control.ClientGroup `yaml:"client_groups"`
	}
	if err := yaml.Unmarshal(onDisk, &cfg); err != nil {
		t.Fatalf("controller.yaml: %v", err)
	}
	if !groupsEqual(cfg.ClientGroups, groups) {
		t.Fatalf("persisted groups = %+v, want %+v", cfg.ClientGroups, groups)
	}
	if !groupsEqual(fleet.ClientGroups(), groups) {
		t.Fatalf("fleet groups = %+v", fleet.ClientGroups())
	}

	// Pushed to the adopted instance (the poll reconciler may also push the
	// same set; assert the final state and at least one push).
	if got := gr.snapshot(); !groupsEqual(got, groups) {
		t.Fatalf("instance groups = %+v, want %+v", got, groups)
	}
	if gr.callCount() == 0 {
		t.Fatal("no groups push reached the instance")
	}

	// GET reads the fleet set back.
	resp, raw = do(http.MethodGet, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET status = %d", resp.StatusCode)
	}
	var got struct {
		Groups []control.ClientGroup `json:"groups"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !groupsEqual(got.Groups, groups) {
		t.Fatalf("GET groups = %+v, want %+v", got.Groups, groups)
	}

	// One invalid group fails the whole call and changes nothing.
	bad := `{"groups":[{"id":"broken","networks":["not-a-cidr"],"records":[]}]}`
	resp, raw = do(http.MethodPut, bad)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad PUT status = %d, want 400 (body=%s)", resp.StatusCode, raw)
	}
	if !groupsEqual(fleet.ClientGroups(), groups) {
		t.Fatal("a rejected push changed the live group set")
	}

	// DELETE clears the fleet and the instance.
	resp, raw = do(http.MethodDelete, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE status = %d, body=%s", resp.StatusCode, raw)
	}
	if len(fleet.ClientGroups()) != 0 {
		t.Fatalf("groups after DELETE = %d, want 0", len(fleet.ClientGroups()))
	}
	if got := gr.snapshot(); len(got) != 0 {
		t.Fatalf("instance groups after DELETE = %d, want 0", len(got))
	}

	// The clear is persisted too (no stale views on restart).
	onDisk, err = os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ClientGroups = nil
	if err := yaml.Unmarshal(onDisk, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.ClientGroups) != 0 {
		t.Fatalf("persisted groups after DELETE = %+v, want none", cfg.ClientGroups)
	}
}

// A restarted instance reports an empty groups hash; the poll reconciler must
// re-push the fleet set once, then stay quiet while the hashes agree.
func TestMaybePushClientGroupsReconciles(t *testing.T) {
	gr := &groupsRec{}
	srv := fakeBlipdWithRec(t, "t", "", &control.HealthResponse{OK: true}, &control.StatsResponse{}, &control.ListResponse{}, nil, nil, gr)
	defer srv.Close()

	fleet := NewFleet(filepath.Join(t.TempDir(), "blipc.yaml"))
	// Seed without persisting/pushing; a fresh instance has nothing yet.
	fleet.SetClientGroupsDefault(sampleClientGroups())
	inst := addReconcileInstance(t, fleet, srv.URL)
	ctx := context.Background()

	// Simulate a restart: the instance reverted to no groups.
	gr.mu.Lock()
	gr.groups = nil
	gr.puts = 0
	gr.mu.Unlock()
	before := gr.putCount()
	fleet.maybePushClientGroups(ctx, inst, &control.StatsResponse{GroupsHash: 0})
	if got := gr.putCount(); got != before+1 {
		t.Fatalf("direct reconcile pushes = %d, want %d", got-before, 1)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(gr.snapshot()) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := gr.snapshot(); !groupsEqual(got, sampleClientGroups()) {
		t.Fatalf("reconciled groups = %+v, want the fleet set", got)
	}

	// Hashes now agree: no further pushes.
	beforeIdle := gr.callCount()
	fleet.maybePushClientGroups(ctx, inst, &control.StatsResponse{GroupsHash: fleet.clientGroupsHash()})
	time.Sleep(50 * time.Millisecond)
	if after := gr.callCount(); after != beforeIdle {
		t.Fatalf("reconciler pushed again with matching hashes: %d -> %d", beforeIdle, after)
	}
}

// SetClientGroups must own the input too, not only the readback snapshot.
func TestSetClientGroupsDoesNotAliasInput(t *testing.T) {
	fleet := NewFleet("")
	in := sampleClientGroups()
	if _, err := fleet.SetClientGroups(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	in[0].Networks[0] = "10.0.0.0/8"
	in[0].Records[0].Value = "203.0.113.99"
	got := fleet.ClientGroups()
	if got[0].Networks[0] != "192.168.1.0/24" {
		t.Errorf("fleet network aliased the input: %q", got[0].Networks[0])
	}
	if got[0].Records[0].Value != "192.168.1.10" {
		t.Errorf("fleet record aliased the input: %q", got[0].Records[0].Value)
	}
}

// Fleet snapshots must not alias the caller's slices: a UI draft mutation must
// not silently change the pushed config.
func TestClientGroupsSnapshotIsACopy(t *testing.T) {
	fleet := NewFleet("")
	in := sampleClientGroups()
	in[0].Records[0].Value = "192.168.1.10"
	in[0].Networks[0] = "192.168.1.0/24"
	if _, err := fleet.SetClientGroups(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	out := fleet.ClientGroups()
	out[0].Records[0].Value = "203.0.113.99"
	out[0].Networks[0] = "10.0.0.0/8"
	again := fleet.ClientGroups()
	if again[0].Records[0].Value != "192.168.1.10" {
		t.Errorf("fleet records aliased the caller: %q", again[0].Records[0].Value)
	}
	if again[0].Networks[0] != "192.168.1.0/24" {
		t.Errorf("fleet networks aliased the caller: %q", again[0].Networks[0])
	}
}

// PUT {"groups":null} is the API's clear path (same as DELETE).
func TestClientGroupsNullClears(t *testing.T) {
	gr := &groupsRec{}
	srv := fakeBlipdWithRec(t, "t", "", &control.HealthResponse{OK: true}, &control.StatsResponse{}, &control.ListResponse{}, nil, nil, gr)
	defer srv.Close()

	fleet := NewFleet(filepath.Join(t.TempDir(), "blipc.yaml"))
	addReconcileInstance(t, fleet, srv.URL)
	s := NewServer("admin", "secret", fleet, nil)
	c := newAuthedClient(t, s)

	body, _ := json.Marshal(map[string]interface{}{"groups": sampleClientGroups()})
	put := func(b []byte) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPut, "/api/client-groups", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	if resp := put(body); resp.StatusCode != http.StatusOK {
		t.Fatalf("install groups: %d", resp.StatusCode)
	}
	if resp := put([]byte(`{"groups":null}`)); resp.StatusCode != http.StatusOK {
		t.Fatalf("null groups: %d, want 200", resp.StatusCode)
	}
	if got := fleet.ClientGroups(); len(got) != 0 {
		t.Fatalf("fleet groups after null = %+v, want empty", got)
	}
	if got := gr.snapshot(); len(got) != 0 {
		t.Fatalf("instance groups after null = %+v, want empty", got)
	}
}

// A pre-groups blipd answers 404. The reconciler must not retry it every
// poll; one attempt then a backoff.
func TestMaybePushClientGroupsBacksOff404(t *testing.T) {
	gr := &groupsRec{unsupported: true}
	srv := fakeBlipdWithRec(t, "t", "", &control.HealthResponse{OK: true}, &control.StatsResponse{}, &control.ListResponse{}, nil, nil, gr)
	defer srv.Close()

	fleet := NewFleet("")
	fleet.SetClientGroupsDefault(sampleClientGroups())
	inst := addReconcileInstance(t, fleet, srv.URL)
	ctx := context.Background()

	fleet.maybePushClientGroups(ctx, inst, &control.StatsResponse{GroupsHash: 0})
	if got := gr.putCount(); got != 1 {
		t.Fatalf("first reconcile attempts = %d, want 1", got)
	}
	fleet.maybePushClientGroups(ctx, inst, &control.StatsResponse{GroupsHash: 0})
	if got := gr.putCount(); got != 1 {
		t.Fatalf("404 was retried immediately: attempts = %d, want 1", got)
	}

	// The node is upgraded and the backoff window expires: the next poll
	// pushes successfully and clears the flag, so recovery is immediate.
	gr.mu.Lock()
	gr.unsupported = false
	gr.mu.Unlock()
	inst.mu.Lock()
	inst.groupsRetryAfter = fleet.now().Add(-time.Second)
	inst.mu.Unlock()
	fleet.maybePushClientGroups(ctx, inst, &control.StatsResponse{GroupsHash: 0})
	if got := gr.putCount(); got != 2 {
		t.Fatalf("post-upgrade attempts = %d, want 2", got)
	}
	if !groupsEqual(gr.snapshot(), sampleClientGroups()) {
		t.Fatalf("post-upgrade groups = %+v", gr.snapshot())
	}
	inst.mu.RLock()
	retry := inst.groupsRetryAfter
	inst.mu.RUnlock()
	if !retry.IsZero() {
		t.Errorf("successful push left groupsRetryAfter = %v", retry)
	}
}

// The records and groups reconcilers must stay independent: drift in one must
// not trigger a push of the other (that is why the hashes are separate).
func TestReconcileScopesAreIndependent(t *testing.T) {
	gr := &groupsRec{}
	rec := &recRec{}
	srv := fakeBlipdWithRec(t, "t", "", &control.HealthResponse{OK: true}, &control.StatsResponse{}, &control.ListResponse{}, nil, nil, rec, gr)
	defer srv.Close()

	fleet := NewFleet("")
	fleet.SetRecordsDefault([]control.RecordEntry{{Domain: "global.lan", Type: "A", Value: "203.0.113.1"}})
	fleet.SetClientGroupsDefault(sampleClientGroups())
	inst := addReconcileInstance(t, fleet, srv.URL)
	ctx := context.Background()

	// Records are in sync; a records reconcile must not touch groups.
	fleet.maybePushRecords(ctx, inst, &control.StatsResponse{RecordsHash: fleet.recordsHash()})
	if n := gr.putCount(); n != 0 {
		t.Fatalf("records reconcile pushed groups (%d)", n)
	}
	// Groups are in sync; a groups reconcile must not touch records.
	fleet.maybePushClientGroups(ctx, inst, &control.StatsResponse{GroupsHash: fleet.clientGroupsHash()})
	if n := rec.callCount(); n != 0 {
		t.Fatalf("groups reconcile pushed records (%d)", n)
	}

	// Real drift on each side pushes only that side.
	fleet.maybePushRecords(ctx, inst, &control.StatsResponse{RecordsHash: 0})
	if n := rec.callCount(); n != 1 {
		t.Fatalf("records pushes = %d, want 1", n)
	}
	if n := gr.putCount(); n != 0 {
		t.Fatalf("records drift pushed groups (%d)", n)
	}
	fleet.maybePushClientGroups(ctx, inst, &control.StatsResponse{GroupsHash: 0})
	if n := gr.putCount(); n != 1 {
		t.Fatalf("groups pushes = %d, want 1", n)
	}
	if n := rec.callCount(); n != 1 {
		t.Fatalf("groups drift pushed records (total %d, want 1)", n)
	}
}

// An invalid set loaded from controller.yaml must be preserved on disk and in
// memory (so a typo is recoverable), and not pushed; a valid save replaces it
// and clears the block.
func TestInvalidDefaultGroupsPreservedAndNotPushed(t *testing.T) {
	gr := &groupsRec{}
	srv := fakeBlipdWithRec(t, "t", "", &control.HealthResponse{OK: true}, &control.StatsResponse{}, &control.ListResponse{}, nil, nil, gr)
	defer srv.Close()

	cfgPath := filepath.Join(t.TempDir(), "blipc.yaml")
	fleet := NewFleet(cfgPath)
	bad := []control.ClientGroup{{ID: "bad", Networks: []string{"not-a-cidr"}}}
	fleet.SetClientGroupsDefault(bad)
	fleet.SetClientGroupsInvalid()
	if err := fleet.persist("test"); err != nil {
		t.Fatal(err)
	}
	// The bad set is still in memory and on disk.
	if got := fleet.ClientGroups(); len(got) != 1 || got[0].ID != "bad" {
		t.Fatalf("invalid set not preserved: %+v", got)
	}
	onDisk, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		ClientGroups []control.ClientGroup `yaml:"client_groups"`
	}
	if err := yaml.Unmarshal(onDisk, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.ClientGroups) != 1 || cfg.ClientGroups[0].ID != "bad" {
		t.Fatalf("invalid set dropped from controller.yaml: %+v", cfg.ClientGroups)
	}

	// Nothing is pushed while the flag is set, from the reconciler or from a
	// one-off pushInstance (instance add / override save).
	inst := addReconcileInstance(t, fleet, srv.URL)
	fleet.maybePushClientGroups(context.Background(), inst, &control.StatsResponse{GroupsHash: 0})
	if got := gr.putCount(); got != 0 {
		t.Fatalf("invalid set was pushed (%d)", got)
	}
	_ = fleet.pushInstance(context.Background(), "a")
	if got := gr.putCount(); got != 0 {
		t.Fatalf("pushInstance pushed the invalid set (%d)", got)
	}

	// A valid save clears the block and pushes.
	if _, err := fleet.SetClientGroups(context.Background(), sampleClientGroups()); err != nil {
		t.Fatal(err)
	}
	if got := gr.putCount(); got == 0 {
		t.Fatal("valid save did not push after clearing the invalid flag")
	}
	if got := fleet.ClientGroups(); !groupsEqual(got, sampleClientGroups()) {
		t.Fatalf("fleet groups after valid save = %+v", got)
	}
}

// A nonzero reported groups_hash proves the node implements the endpoint, so
// the 404 window must not delay either a real update or an empty clear.
func TestNonzeroGroupsHashClearsBackoff(t *testing.T) {
	gr := &groupsRec{unsupported: true}
	srv := fakeBlipdWithRec(t, "t", "", &control.HealthResponse{OK: true}, &control.StatsResponse{}, &control.ListResponse{}, nil, nil, gr)
	defer srv.Close()

	fleet := NewFleet("")
	fleet.SetClientGroupsDefault(sampleClientGroups())
	inst := addReconcileInstance(t, fleet, srv.URL)
	ctx := context.Background()

	// A 404 arms the window.
	fleet.maybePushClientGroups(ctx, inst, &control.StatsResponse{GroupsHash: 0})
	if got := gr.putCount(); got != 1 {
		t.Fatalf("initial 404 attempts = %d, want 1", got)
	}

	// The node is upgraded; its reported hash is nonzero while the window is
	// still armed. It must be cleared and the push attempted now.
	gr.mu.Lock()
	gr.unsupported = false
	gr.mu.Unlock()
	fleet.maybePushClientGroups(ctx, inst, &control.StatsResponse{GroupsHash: 12345})
	if got := gr.putCount(); got != 2 {
		t.Fatalf("nonzero hash did not clear the window: attempts = %d, want 2", got)
	}
	if !groupsEqual(gr.snapshot(), sampleClientGroups()) {
		t.Fatalf("groups after recovery = %+v", gr.snapshot())
	}
	inst.mu.RLock()
	retry := inst.groupsRetryAfter
	inst.mu.RUnlock()
	if !retry.IsZero() {
		t.Errorf("successful push left groupsRetryAfter = %v", retry)
	}

	// Desired set becomes empty while the node still reports the old hash:
	// the clear must go out, not wait for any window.
	fleet.SetClientGroupsDefault(nil)
	fleet.maybePushClientGroups(ctx, inst, &control.StatsResponse{GroupsHash: 12345})
	if got := gr.putCount(); got != 3 {
		t.Fatalf("empty clear attempts = %d, want 3", got)
	}
	if got := gr.snapshot(); len(got) != 0 {
		t.Fatalf("instance groups after clear = %+v, want empty", got)
	}
}
