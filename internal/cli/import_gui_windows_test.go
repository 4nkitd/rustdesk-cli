package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/4nkitd/rustdesk-cli/internal/config"
)

func windowsImportHome(t *testing.T) (appData string) {
	t.Helper()
	home := t.TempDir()
	appData = filepath.Join(t.TempDir(), "redirected", "Roaming")
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", appData)
	t.Setenv("RDC_CONFIG", filepath.Join(home, "rdcli.toml"))
	return appData
}

func importGUIDefaultSource(t *testing.T, args ...string) (string, error) {
	t.Helper()
	root := NewRootCmd()
	root.SetArgs(append([]string{"import-gui"}, args...))
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&bytes.Buffer{})
	err := root.Execute()
	return out.String(), err
}

func TestImportGUIDetectsWindowsPeersDir(t *testing.T) {
	peersDir := filepath.Join(windowsImportHome(t), "RustDesk", "config", "peers")
	if err := os.MkdirAll(peersDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for id, body := range map[string]string{
		"123456789": "password = [48, 48, 65]\n[info]\nusername = \"jane\"\nhostname = \"home-pc\"\nplatform = \"Windows\"\n",
		"192.0.2.7": "password = [48, 48, 66]\n[info]\nusername = \"jane\"\nhostname = \"lab-pc\"\nplatform = \"Windows\"\n",
	} {
		if err := os.WriteFile(filepath.Join(peersDir, id+".toml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if out, err := importGUIDefaultSource(t); err != nil || out != "imported 2 peers\n" {
		t.Fatalf("import-gui = %q, %v", out, err)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if p := cfg.Peers["123456789"]; p.Password != "00A" || p.Name != "jane-home-pc" {
		t.Errorf("RustDesk ID peer = %+v", p)
	}
	if p := cfg.Peers["192.0.2.7"]; p.Password != "00B" || p.Name != "jane-lab-pc" {
		t.Errorf("direct IP peer = %+v", p)
	}

	if out, err := importGUIDefaultSource(t); err != nil || out != "imported 0 peers\n" {
		t.Fatalf("second import-gui = %q, %v", out, err)
	}
}

func TestImportGUIWithoutWindowsPeersDir(t *testing.T) {
	windowsImportHome(t)
	_, err := importGUIDefaultSource(t)
	if err == nil || !strings.Contains(err.Error(), "no RustDesk peers directory found") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(config.Path()); !os.IsNotExist(err) {
		t.Fatalf("failed import touched the config: %v", err)
	}
}
