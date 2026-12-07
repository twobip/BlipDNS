package controller

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureSetupTokenCreatesReusesAndLocksDown(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "blipc.yaml")
	tok, path, err := EnsureSetupToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(tok) != 64 {
		t.Fatalf("token length = %d, want 64 hex chars", len(tok))
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("mode = %o, want 0600", fi.Mode().Perm())
	}
	tok2, path2, err := EnsureSetupToken(cfg)
	if err != nil || tok2 != tok || path2 != path {
		t.Fatalf("reuse = %q %q %v, want same token/path", tok2, path2, err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := EnsureSetupToken(cfg); err != nil {
		t.Fatal(err)
	}
	fi, _ = os.Stat(path)
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("mode after reuse = %o, want 0600", fi.Mode().Perm())
	}
}
