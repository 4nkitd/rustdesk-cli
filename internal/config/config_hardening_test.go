package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLoadRejectsSymlink(t *testing.T) {
	for _, dangling := range []bool{false, true} {
		name := "existing"
		if dangling {
			name = "dangling"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.toml")
			target := filepath.Join(dir, "target.toml")
			if !dangling {
				if err := os.WriteFile(target, []byte("access_token = \"fixture\"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink("target.toml", path); err != nil {
				if runtime.GOOS == "windows" {
					t.Skipf("symlinks unavailable: %v", err)
				}
				t.Fatal(err)
			}
			t.Setenv("RDC_CONFIG", path)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), "symlink") {
				t.Fatalf("Load symlink error = %v, want symlink rejection", err)
			}
		})
	}
}

func TestLoadRejectsNonRegular(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RDC_CONFIG", path)
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "non-regular") {
		t.Fatalf("Load directory error = %v, want non-regular rejection", err)
	}
}

func TestLoadRejectsPermissiveMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not enforced on Windows")
	}
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o666, 0o660} {
		t.Run(mode.String(), func(t *testing.T) {
			path := writeTempConfig(t, "access_token = \"fixture\"\n")
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), "chmod 600") {
				t.Fatalf("Load mode %o error = %v, want remediation mentioning chmod 600", mode, err)
			}
		})
	}
}

func TestLoadAcceptsPrivateModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not enforced on Windows")
	}
	for _, mode := range []os.FileMode{0o600, 0o400} {
		t.Run(mode.String(), func(t *testing.T) {
			path := writeTempConfig(t, "access_token = \"fixture\"\n")
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load mode %o failed: %v", mode, err)
			}
			if cfg.AccessToken != "fixture" {
				t.Fatalf("AccessToken = %q", cfg.AccessToken)
			}
		})
	}
}

func TestLoadRejectsOversizedConfig(t *testing.T) {
	writeTempConfig(t, strings.Repeat("a", MaxConfigBytes+1))
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("Load oversized error = %v, want size-limit rejection", err)
	}
}
