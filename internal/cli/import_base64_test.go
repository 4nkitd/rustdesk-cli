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

// libsodium, which RustDesk decodes with, rejects non-zero trailing bits and
// any byte outside the alphabet. Go's StdEncoding accepts the first and skips
// \r and \n, so a crafted name could alias a real peer's ID.
func TestDecodeRustDeskPeerIDIsStrict(t *testing.T) {
	for _, name := range []string{
		"base64_MTkyLjE2OC4xLjU6MjExMTh=",
		"base64_MTkyLjE2OC4xLjU6Mj\nExMTg=",
		"base64_MTkyLjE2OC4xLjU6Mj\rExMTg=",
		"base64_MTkyLjE2OC4xLjU6MjExMTg",
		"base64_/w==",
	} {
		if got := decodeRustDeskPeerID(name); got != "" {
			t.Errorf("decodeRustDeskPeerID(%q) = %q, want it skipped", name, got)
		}
	}
}

func runImportGUI(t *testing.T, peersDir string, extra ...string) string {
	t.Helper()
	var out bytes.Buffer
	root := NewRootCmd()
	root.SetArgs(append([]string{"import-gui", "--source", peersDir}, extra...))
	root.SetOut(&out)
	if err := root.Execute(); err != nil {
		t.Fatalf("import-gui: %v", err)
	}
	return out.String()
}

// Builds before the decoding fix stored the encoded file name as the ID. An
// unpadded one never broke the config, so it is still there after upgrading,
// and the decoded import next to it made every name and tag ambiguous.
func TestImportGUIMigratesEncodedIDFromOlderBuilds(t *testing.T) {
	const stale, id = "base64_W2ZlODA6OjFdOjIxMTE4", "[fe80::1]:21118"
	peersDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(peersDir, stale+".toml"), []byte("password = [48, 48, 65]\n[info]\nplatform = \"Linux\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RDC_CONFIG", filepath.Join(t.TempDir(), "config.toml"))
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Peers[stale] = config.Peer{Password: "00A", Name: "lab"}
	cfg.AddTag(stale, "linux")
	cfg.AddTag(stale, "kept-by-user")
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}

	runImportGUI(t, peersDir)

	cfg, err = config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.Peers[stale]; ok {
		t.Errorf("stale encoded ID survived the import: %v", cfg.Peers)
	}
	if _, ok := cfg.Tags[stale]; ok {
		t.Errorf("stale encoded ID kept its tags: %v", cfg.Tags)
	}
	if p := cfg.Peers[id]; p.Password != "00A" || p.Name != "lab" {
		t.Errorf("peer %s = %+v, want the migrated password and name", id, p)
	}
	if tags := cfg.TagsFor(id); len(tags) != 2 || tags[0] != "kept-by-user" || tags[1] != "linux" {
		t.Errorf("tags for %s = %v, want both tags carried over", id, tags)
	}
	if got, _, err := ResolveRef(cfg, "linux"); err != nil || got != id {
		t.Errorf("ResolveRef(linux) = %q, %v; want the one decoded peer", got, err)
	}
}

// A second, non-canonical spelling of the same ID must not override the file
// RustDesk itself would read, even with --force.
func TestImportGUIIgnoresNonCanonicalDuplicate(t *testing.T) {
	peersDir := t.TempDir()
	write := func(name, password string) {
		body := "password = [" + password + "]\n[info]\nplatform = \"Linux\"\n"
		if err := os.WriteFile(filepath.Join(peersDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("base64_MTkyLjE2OC4xLjU6MjExMTg=.toml", "48, 48, 65")
	write("base64_MTkyLjE2OC4xLjU6MjExMTh=.toml", "49, 49, 66")
	t.Setenv("RDC_CONFIG", filepath.Join(t.TempDir(), "config.toml"))

	if out := runImportGUI(t, peersDir, "--force"); out != "imported 1 peers\n" {
		t.Errorf("output = %q, want one peer imported", out)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if p := cfg.Peers["192.168.1.5:21118"]; p.Password != "00A" || len(cfg.Peers) != 1 {
		t.Errorf("peers = %+v, want only the canonical file's password", cfg.Peers)
	}
}
