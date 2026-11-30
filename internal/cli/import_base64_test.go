package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/4nkitd/rustdesk-cli/internal/config"
)

// RustDesk stores a peer whose ID contains <>:/\|?* in a file named "base64_"
// plus the standard padded base64 of the ID, and decodes it back when it lists
// peers (PeerConfig::path and PeerConfig::peers in hbb_common config.rs).
func TestParsePeerFileDecodesRustDeskBase64Names(t *testing.T) {
	for _, tc := range []struct {
		file, want string
	}{
		{"base64_MTkyLjE2OC4xLjU6MjExMTg=.toml", "192.168.1.5:21118"},
		{"base64_W2ZlODA6OjFdOjIxMTE4.toml", "[fe80::1]:21118"},
		{"base64_.toml", "base64_"},
		{"base64_!!!.toml", ""},
		{"123456789.toml", "123456789"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tc.file)
			if err := os.WriteFile(path, []byte("password = []\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			id, _, _, _, err := parsePeerFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if id != tc.want {
				t.Fatalf("id = %q, want %q", id, tc.want)
			}
		})
	}
}

// An import must leave a config that every later command can load and a peer
// ID that resolves to the machine RustDesk saved.
func TestImportGUIBase64PeerKeepsConfigUsable(t *testing.T) {
	peersDir := t.TempDir()
	body := "password = [48, 48, 65]\n[info]\nplatform = \"Linux\"\n"
	if err := os.WriteFile(filepath.Join(peersDir, "base64_MTkyLjE2OC4xLjU6MjExMTg=.toml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RDC_CONFIG", filepath.Join(t.TempDir(), "config.toml"))

	root := NewRootCmd()
	root.SetArgs([]string{"import-gui", "--source", peersDir})
	root.SetOut(&bytes.Buffer{})
	if err := root.Execute(); err != nil {
		t.Fatalf("import-gui: %v", err)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("config unreadable after import: %v", err)
	}
	if _, ok := cfg.Peers["192.168.1.5:21118"]; !ok {
		t.Fatalf("peers = %v, want the decoded ID 192.168.1.5:21118", cfg.Peers)
	}
	id, password, err := ResolveRef(cfg, "linux")
	if err != nil || id != "192.168.1.5:21118" || password != "00A" {
		t.Fatalf("ResolveRef(linux) = %q, %q, %v", id, password, err)
	}
}
