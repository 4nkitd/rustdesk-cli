package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGUIAccessTokenOnWindows(t *testing.T) {
	appData := filepath.Join(t.TempDir(), "redirected", "Roaming")
	t.Setenv("USERPROFILE", t.TempDir())
	t.Setenv("APPDATA", appData)
	if got := GUIAccessToken(); got != "" {
		t.Fatalf("token without a desktop app = %q", got)
	}
	dir := filepath.Join(appData, "RustDesk", "config")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "RustDesk_local.toml"), []byte("remote_id = ''\n\n[options]\naccess_token = 'fixture-token'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := GUIAccessToken(); got != "fixture-token" {
		t.Fatalf("token = %q", got)
	}
}
