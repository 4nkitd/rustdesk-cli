package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/4nkitd/rustdesk-cli/internal/config"
)

// RustDesk stores the name a user gives a peer as options.alias
// (main_set_peer_alias in flutter_ffi.rs).
func TestParsePeerFilePrefersAlias(t *testing.T) {
	const info = "[info]\nusername = 'jane'\nhostname = 'home-pc'\nplatform = 'Windows'\n"
	for _, tc := range []struct{ name, body, want string }{
		{"alias before info", "password = []\n[options]\nalias = 'lab-vpn'\n" + info, "lab-vpn"},
		{"alias after info", "password = []\n" + info + "[options]\nalias = \"jane's # lab\"\n", "jane's # lab"},
		{"empty alias", "[options]\nalias = ''\n" + info, "jane-home-pc"},
		{"blank alias", "[options]\nalias = '  '\n" + info, "jane-home-pc"},
		{"similar key", "[options]\nalias_old = 'nope'\n" + info, "jane-home-pc"},
		{"other section", "[ui_flutter]\nalias = 'nope'\n" + info, "jane-home-pc"},
		{"alias only", "[options]\nalias = 'lab-vpn'\n", "lab-vpn"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "192.0.2.7.toml")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			id, _, name, _, err := parsePeerFile(path)
			if err != nil || id != "192.0.2.7" || name != tc.want {
				t.Fatalf("id %q, name %q, err %v; want name %q", id, name, err, tc.want)
			}
		})
	}
}

// Two routes to one machine share its username and hostname, so only the alias
// keeps their names distinct.
func TestImportGUIAliasesResolveRoutesToOneMachine(t *testing.T) {
	src := t.TempDir()
	t.Setenv("RDC_CONFIG", filepath.Join(t.TempDir(), "config.toml"))
	for id, alias := range map[string]string{"192.0.2.7": "home-vpn", "198.51.100.7": "home-lan"} {
		body := "password = [48, 48, 65]\n[options]\nalias = '" + alias + "'\n[info]\nusername = 'jane'\nhostname = 'home-pc'\nplatform = 'Windows'\n"
		if err := os.WriteFile(filepath.Join(src, id+".toml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if out := runImportGUI(t, src); out != "imported 2 peers\n" {
		t.Fatal(out)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]string{"home-vpn": "192.0.2.7", "home-lan": "198.51.100.7"} {
		if id, _, err := ResolveRef(cfg, ref); err != nil || id != want {
			t.Errorf("ResolveRef(%q) = %q, %v; want %q", ref, id, err, want)
		}
	}
}

func TestImportGUIKeepsConfiguredNameWithoutForce(t *testing.T) {
	src := t.TempDir()
	t.Setenv("RDC_CONFIG", filepath.Join(t.TempDir(), "config.toml"))
	cfg := &config.Config{Peers: map[string]config.Peer{"192.0.2.7": {Name: "mine", Password: "saved"}}, Tags: map[string][]string{}}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "192.0.2.7.toml"), []byte("password = [48, 48, 65]\n[options]\nalias = 'theirs'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(want config.Peer) {
		t.Helper()
		got, err := config.Load()
		if err != nil || got.Peers["192.0.2.7"] != want {
			t.Fatalf("peer = %+v, %v; want %+v", got.Peers["192.0.2.7"], err, want)
		}
	}
	runImportGUI(t, src)
	check(config.Peer{Name: "mine", Password: "saved"})
	runImportGUI(t, src, "--force")
	check(config.Peer{Name: "theirs", Password: "00A"})
}
