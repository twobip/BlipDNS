package controller

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// EnsureSetupToken returns the one-time first-run setup token, creating it
// beside the controller config when absent. The file is 0600; the token is
// only needed until /api/setup succeeds. An empty config path is an error:
// the caller then falls back to loopback-only setup.
func EnsureSetupToken(configPath string) (token, path string, err error) {
	configPath = strings.TrimSpace(configPath)
	if configPath == "" {
		return "", "", fmt.Errorf("controller: setup token needs a config path")
	}
	path = configPath + ".setup-token"
	if b, rerr := os.ReadFile(path); rerr == nil {
		if tok := strings.TrimSpace(string(b)); tok != "" {
			_ = os.Chmod(path, 0600)
			return tok, path, nil
		}
	}
	raw := make([]byte, 32)
	if _, rerr := rand.Read(raw); rerr != nil {
		return "", "", fmt.Errorf("controller: generate setup token: %w", rerr)
	}
	token = hex.EncodeToString(raw)
	dir := filepath.Dir(path)
	tmp, terr := os.CreateTemp(dir, ".setup-token-*")
	if terr != nil {
		return "", "", fmt.Errorf("controller: create setup token: %w", terr)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if cerr := tmp.Chmod(0600); cerr != nil {
		_ = tmp.Close()
		return "", "", fmt.Errorf("controller: chmod setup token: %w", cerr)
	}
	if _, werr := tmp.WriteString(token + "\n"); werr != nil {
		_ = tmp.Close()
		return "", "", fmt.Errorf("controller: write setup token: %w", werr)
	}
	if cerr := tmp.Close(); cerr != nil {
		return "", "", fmt.Errorf("controller: close setup token: %w", cerr)
	}
	if rerr := os.Rename(tmpName, path); rerr != nil {
		return "", "", fmt.Errorf("controller: install setup token: %w", rerr)
	}
	_ = os.Chmod(path, 0600)
	return token, path, nil
}
