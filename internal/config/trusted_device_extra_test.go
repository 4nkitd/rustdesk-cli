package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestTrustedDeviceConfigRoundTripQuotesAndControls(t *testing.T) {
	values := []string{
		`plain`,
		`with "quotes" and \backslash`,
		"line\nbreak\ttab\rCR\x00NUL\x1bESC\x7f",
		`scope|v2|"quoted"|#comment|=value`,
		"unicode-é-漢字-🙂",
	}
	for _, value := range values {
		t.Run(strings.ToValidUTF8(strings.NewReplacer("\n", "\\n", "\r", "\\r", "\x00", "\\0", "\x1b", "\\e").Replace(value), "?"), func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.toml")
			t.Setenv("RDC_CONFIG", path)
			cfg := &Config{
				Server: "srv.example",
				Peers: map[string]Peer{
					"42": {Name: "home", Password: "pw", TrustedDeviceToken: value, TrustedDeviceScope: value},
				},
				Tags: map[string][]string{},
			}
			if err := cfg.Save(); err != nil {
				t.Fatalf("save: %v", err)
			}
			for round := 0; round < 2; round++ {
				loaded, err := Load()
				if err != nil {
					t.Fatalf("load round %d: %v", round, err)
				}
				token, scope, ok := loaded.TrustedDevice("42")
				if !ok || token != value || scope != value {
					t.Fatalf("round %d token/scope = %q/%q ok=%v, want %q", round, token, scope, ok, value)
				}
				if err := loaded.Save(); err != nil {
					t.Fatalf("resave round %d: %v", round, err)
				}
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(data), "trusted_device_token = ") || !strings.Contains(string(data), "trusted_device_scope = ") {
				t.Fatalf("saved config missing trusted-device fields:\n%s", data)
			}
			assertConfigDirectoryEntries(t, dir, "config.toml")
		})
	}
}

func TestConfigUpdateFailuresPreserveConfigAndLeaveNoTemps(t *testing.T) {
	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target.toml")
		original := "access_token = \"original\"\n"
		if err := os.WriteFile(target, []byte(original), 0o600); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "config.toml")
		if err := os.Symlink("target.toml", path); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlinks unavailable: %v", err)
			}
			t.Fatal(err)
		}
		t.Setenv("RDC_CONFIG", path)
		called := false
		if err := Update(func(cfg *Config) error {
			called = true
			cfg.SetTrustedDevice("42", "new", "scope")
			return nil
		}); err == nil {
			t.Fatal("Update followed a symlink")
		}
		if called {
			t.Fatal("Update ran mutation callback on symlink config")
		}
		data, err := os.ReadFile(target)
		if err != nil || string(data) != original {
			t.Fatalf("symlink target changed: %q %v", data, err)
		}
		if link, err := os.Readlink(path); err != nil || link != "target.toml" {
			t.Fatalf("symlink changed: %q %v", link, err)
		}
		assertConfigDirectoryEntries(t, dir, "config.toml", "target.toml")
	})

	t.Run("oversize", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.toml")
		original := strings.Repeat("a", MaxConfigBytes+1)
		if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("RDC_CONFIG", path)
		if err := Update(func(cfg *Config) error {
			cfg.SetTrustedDevice("42", "new", "scope")
			return nil
		}); err == nil || !strings.Contains(err.Error(), "larger than") {
			t.Fatalf("oversize Update error = %v", err)
		}
		data, err := os.ReadFile(path)
		if err != nil || string(data) != original {
			t.Fatalf("oversize config changed: len=%d err=%v", len(data), err)
		}
		assertConfigDirectoryEntries(t, dir, "config.toml")
	})

	t.Run("malformed", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.toml")
		original := "[tags]\n\"1\" = [\"unterminated\n"
		if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("RDC_CONFIG", path)
		if err := Update(func(cfg *Config) error {
			cfg.SetTrustedDevice("42", "new", "scope")
			return nil
		}); err == nil || !strings.Contains(err.Error(), "parse") {
			t.Fatalf("malformed Update error = %v", err)
		}
		data, err := os.ReadFile(path)
		if err != nil || string(data) != original {
			t.Fatalf("malformed config changed: %q %v", data, err)
		}
		assertConfigDirectoryEntries(t, dir, "config.toml")
	})
}
