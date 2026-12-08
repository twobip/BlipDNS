package controller

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The setup wizard bind step persists `listen` without touching other keys.
func TestSetupListenPersistsOnlyListenKey(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "blipc.yaml")
	if err := os.WriteFile(cfg, []byte("listen: \"127.0.0.1:8500\"\nusername: \"admin\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	srv := NewServerWithConfig("admin", "test-password-123", NewFleet(""), nil, cfg, "")

	body := strings.NewReader(`{"listen":"0.0.0.0:8600"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/setup/listen", body)
	rec := httptest.NewRecorder()
	srv.handleSetupListen(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "0.0.0.0:8600") || !strings.Contains(rec.Body.String(), "restart_required") {
		t.Fatalf("unexpected response: %s", rec.Body.String())
	}
	raw, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `0.0.0.0:8600`) {
		t.Fatalf("listen not persisted: %s", raw)
	}
	if !strings.Contains(string(raw), "admin") {
		t.Fatalf("unrelated keys clobbered: %s", raw)
	}
	// The readback must reflect the just-saved value, not the boot value.
	get := httptest.NewRequest(http.MethodGet, "/api/setup/listen", nil)
	getRec := httptest.NewRecorder()
	srv.handleSetupListen(getRec, get)
	if getRec.Code != http.StatusOK || !strings.Contains(getRec.Body.String(), "0.0.0.0:8600") {
		t.Fatalf("readback after POST = %d %s", getRec.Code, getRec.Body.String())
	}
}

func TestSetupListenRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "blipc.yaml")
	srv := NewServerWithConfig("admin", "test-password-123", NewFleet(""), nil, cfg, "")
	for _, tc := range []struct {
		name string
		body string
	}{
		{"no port", `{"listen":"127.0.0.1"}`},
		{"bad port", `{"listen":"127.0.0.1:abc"}`},
		{"port zero", `{"listen":"127.0.0.1:0"}`},
		{"port huge", `{"listen":"127.0.0.1:99999"}`},
		{"empty host", `{"listen":":8500"}`},
		{"not json", `nope`},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/setup/listen", strings.NewReader(tc.body))
		rec := httptest.NewRecorder()
		srv.handleSetupListen(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %d", tc.name, rec.Code)
		}
	}
	srv.SetListen("0.0.0.0:8500")
	req := httptest.NewRequest(http.MethodGet, "/api/setup/listen", nil)
	rec := httptest.NewRecorder()
	srv.handleSetupListen(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("GET: expected 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "0.0.0.0:8500") || !strings.Contains(rec.Body.String(), `"configured":true`) {
		t.Errorf("GET body = %s", rec.Body.String())
	}
}

// Fleet saves must not materialize an absent dashboard_tls key: the code
// default is HTTPS, and writing `dashboard_tls: false` flipped fresh
// controllers to plaintext on their next restart. An explicit value must
// still round-trip untouched.
func TestSaveConfigPreservesDashboardTLSAbsence(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "blipc.yaml")
	if err := os.WriteFile(cfg, []byte("listen: \"127.0.0.1:8500\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f := NewFleet(cfg)
	if err := f.saveConfig(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "dashboard_tls") {
		t.Fatalf("absent dashboard_tls was materialized: %s", raw)
	}
	if err := persistListenKey(cfg, "127.0.0.1:8501"); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "dashboard_tls") {
		t.Fatalf("persistListenKey materialized dashboard_tls: %s", raw)
	}
	if err := f.saveConfig(); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "dashboard_tls") {
		t.Fatalf("second save materialized dashboard_tls: %s", raw)
	}

	explicit := []byte("listen: \"127.0.0.1:8500\"\ndashboard_tls: true\n")
	if err := os.WriteFile(cfg, explicit, 0600); err != nil {
		t.Fatal(err)
	}
	if err := f.saveConfig(); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "dashboard_tls: true") {
		t.Fatalf("explicit dashboard_tls lost: %s", raw)
	}
}

func TestSetupListenRejectsUnbindableHost(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "blipc.yaml")
	srv := NewServerWithConfig("admin", "test-password-123", NewFleet(""), nil, cfg, "")
	req := httptest.NewRequest(http.MethodPost, "/api/setup/listen", strings.NewReader(`{"listen":"203.0.113.1:8600"}`))
	rec := httptest.NewRecorder()
	srv.handleSetupListen(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("non-local host: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestSetupListenRejectsPrivilegedPortWhenUnprivileged(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root; privileged port is allowed")
	}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "blipc.yaml")
	srv := NewServerWithConfig("admin", "test-password-123", NewFleet(""), nil, cfg, "")
	req := httptest.NewRequest(http.MethodPost, "/api/setup/listen", strings.NewReader(`{"listen":"127.0.0.1:80"}`))
	rec := httptest.NewRecorder()
	srv.handleSetupListen(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("privileged port: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestConfiguredOperatorCanReopenSetup(t *testing.T) {
	srv := NewServerWithConfig("admin", "test-password-123", NewFleet(""), UI(), "", "")
	h := srv.Handler()
	cookie := loginSessionCookie(t, h)
	req := httptest.NewRequest(http.MethodGet, "/setup", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Set up your BlipDNS controller") {
		t.Fatalf("authenticated /setup: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestSetupListenRequiresSession(t *testing.T) {
	srv := NewServerWithConfig("admin", "test-password-123", NewFleet(""), UI(), "", "")
	h := srv.Handler()
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		req := httptest.NewRequest(method, "/api/setup/listen", strings.NewReader(`{"listen":"0.0.0.0:8500"}`))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s without session: status=%d, want 401", method, rec.Code)
		}
	}
}

func TestConfiguredSetupRedirectsUnauthenticated(t *testing.T) {
	srv := NewServerWithConfig("admin", "test-password-123", NewFleet(""), UI(), "", "")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/setup", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatalf("unauthenticated configured /setup: status=%d location=%q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestSetupListenRejectsPlainRemoteRefusedAtStartup(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "blipc.yaml")
	srv := NewServerWithConfig("admin", "test-password-123", NewFleet(""), nil, cfg, "")
	srv.SetPlainRemoteRefused(true)
	req := httptest.NewRequest(http.MethodPost, "/api/setup/listen", strings.NewReader(`{"listen":"0.0.0.0:8600"}`))
	rec := httptest.NewRecorder()
	srv.handleSetupListen(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "refused at startup") {
		t.Fatalf("plain remote: status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Loopback remains valid with plaintext.
	req = httptest.NewRequest(http.MethodPost, "/api/setup/listen", strings.NewReader(`{"listen":"127.0.0.1:8600"}`))
	rec = httptest.NewRecorder()
	srv.handleSetupListen(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("loopback plain: status=%d body=%s", rec.Code, rec.Body.String())
	}
}
