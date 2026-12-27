package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadConfigText(t *testing.T, body string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	t.Setenv("RDC_CONFIG", path)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load()
}

func TestPeerAllowInsecureParsing(t *testing.T) {
	const peer = "[peers.\"192.0.2.10\"]\nname = \"vpn\"\n"
	for _, tc := range []struct {
		name, line    string
		want, wantErr bool
	}{
		{name: "missing"},
		{name: "false", line: "allow_insecure = false\n"},
		{name: "true", line: "allow_insecure = true\n", want: true},
		{name: "comment", line: "allow_insecure = true # tunnel\n", want: true},
		{name: "commented out", line: "# allow_insecure = true\n"},
		{name: "similar key", line: "allow_insecure_x = true\n"},
		{name: "quoted", line: "allow_insecure = \"true\"\n", wantErr: true},
		{name: "number", line: "allow_insecure = 1\n", wantErr: true},
		{name: "wrong case", line: "allow_insecure = True\n", wantErr: true},
		{name: "empty", line: "allow_insecure =\n", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadConfigText(t, "allow_insecure = true\n"+peer+tc.line+"[peers.\"192.0.2.20\"]\nname = \"lan\"\n")
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "allow_insecure") {
					t.Fatalf("err = %v, want an allow_insecure error", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.Peers["192.0.2.10"].AllowInsecure; got != tc.want {
				t.Errorf("AllowInsecure = %v, want %v", got, tc.want)
			}
			if cfg.Peers["192.0.2.20"].AllowInsecure {
				t.Error("setting leaked into another peer")
			}
		})
	}
}

func TestPeerAllowInsecureSave(t *testing.T) {
	cfg, err := loadConfigText(t, "[peers.\"192.0.2.10\"]\nallow_insecure = true\n[peers.\"192.0.2.20\"]\nallow_insecure = false\n")
	if err != nil {
		t.Fatal(err)
	}
	cfg.SetPeersPassword("192.0.2.10", "changed")
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(Path())
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(data), "allow_insecure"); n != 1 {
		t.Fatalf("allow_insecure written %d times, want only the enabled peer:\n%s", n, data)
	}
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Peers["192.0.2.10"].AllowInsecure || cfg.Peers["192.0.2.20"].AllowInsecure {
		t.Fatalf("peers after round trip = %+v", cfg.Peers)
	}
}
