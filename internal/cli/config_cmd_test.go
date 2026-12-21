package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func runConfigCmd(t *testing.T, args ...string) (string, error) {
	t.Helper()
	root := &cobra.Command{Use: "rdcli"}
	registerCommonFlags(root)
	root.AddCommand(newConfigCmd())
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), err
}

func TestConfigCmdPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	t.Setenv("RDC_CONFIG", path)
	out, err := runConfigCmd(t, "config", "path")
	if err != nil {
		t.Fatal(err)
	}
	if out != path+"\n" {
		t.Fatalf("config path output = %q, want %q", out, path+"\n")
	}
}

func TestConfigCmdCheckReportsMetadataWithoutContents(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	t.Setenv("RDC_CONFIG", path)
	secret := "contents-secret-canary"
	if err := os.WriteFile(path, []byte("access_token = \""+secret+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	mode := fmt.Sprintf("%04o", info.Mode().Perm())
	out, err := runConfigCmd(t, "config", "check")
	if err != nil {
		t.Fatalf("config check failed: %v", err)
	}
	for _, want := range []string{"path: " + path, "mode: " + mode, "owner:", "status: ok"} {
		if !strings.Contains(out, want) {
			t.Errorf("config check missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, secret) {
		t.Fatalf("config check printed file contents: %q", out)
	}

	outJSON, err := runConfigCmd(t, "config", "check", "--json")
	if err != nil {
		t.Fatalf("config check --json failed: %v", err)
	}
	if !strings.Contains(outJSON, `"path"`) || !strings.Contains(outJSON, `"mode":"`+mode+`"`) || !strings.Contains(outJSON, `"owner"`) {
		t.Fatalf("config check JSON missing metadata: %s", outJSON)
	}
	if strings.Contains(outJSON, secret) {
		t.Fatalf("config check JSON printed file contents: %s", outJSON)
	}
}

func TestConfigCmdCheckMissingAndInsecure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	t.Setenv("RDC_CONFIG", path)
	out, err := runConfigCmd(t, "config", "check")
	if err != nil {
		t.Fatalf("missing config check failed: %v", err)
	}
	if !strings.Contains(out, "exists: false") || !strings.Contains(out, "status: missing") {
		t.Fatalf("missing check output = %q", out)
	}

	if err := os.WriteFile(path, []byte("access_token = \"secret\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		out, err = runConfigCmd(t, "config", "check")
		if err != nil {
			t.Fatalf("insecure config check failed: %v", err)
		}
		if !strings.Contains(out, "mode: 0644") || !strings.Contains(out, "chmod 600") {
			t.Fatalf("insecure check output = %q", out)
		}
		if strings.Contains(out, "secret") {
			t.Fatalf("insecure check printed contents: %q", out)
		}
	}
}

func TestConfigCmdCheckSymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	target := filepath.Join(dir, "target.toml")
	secret := "target-secret-canary"
	if err := os.WriteFile(target, []byte("access_token = \""+secret+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target.toml", path); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks unavailable: %v", err)
		}
		t.Fatal(err)
	}
	t.Setenv("RDC_CONFIG", path)
	out, err := runConfigCmd(t, "config", "check")
	if err != nil {
		t.Fatalf("symlink config check failed: %v", err)
	}
	if !strings.Contains(out, "type: symlink") || !strings.Contains(out, "symlink rejected") {
		t.Fatalf("symlink check output = %q", out)
	}
	if strings.Contains(out, secret) {
		t.Fatalf("symlink check printed target contents: %q", out)
	}
}
