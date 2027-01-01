package cli

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/4nkitd/rustdesk-cli/internal/config"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func isolateCLITest(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	for _, key := range []string{"RDC_POLICY", "RDC_AUDIT_LOG", "RDC_PASSWORD", "RDC_TOKEN", "RDC_OTP", "RDC_KEY", "RDC_SERVER"} {
		t.Setenv(key, "")
	}
	t.Setenv("RDC_CONFIG", filepath.Join(home, "config.toml"))
	return home
}

func writePolicyFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newPolicyCommand(t *testing.T) *cobra.Command {
	t.Helper()
	cmd := &cobra.Command{Use: "test"}
	registerCommonFlags(cmd)
	return cmd
}

func mustParsePolicy(t *testing.T, body string) *policy {
	t.Helper()
	p, err := parsePolicy([]byte(body))
	if err != nil {
		t.Fatalf("parsePolicy(%s): %v", body, err)
	}
	return p
}

func runCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	root := NewRootCmd()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), err
}

func TestPolicyStrictParsing(t *testing.T) {
	bad := map[string]string{
		"unknown field":        `{"version":1,"extra":true}`,
		"missing version":      `{}`,
		"wrong version":        `{"version":2}`,
		"empty file":           " \n\t",
		"trailing object":      `{"version":1}{"version":1}`,
		"trailing garbage":     `{"version":1} x`,
		"empty servers":        `{"version":1,"allowed_servers":[]}`,
		"empty peers":          `{"version":1,"allowed_peers":[]}`,
		"empty tags":           `{"version":1,"allowed_tags":[]}`,
		"null servers":         `{"version":1,"allowed_servers":null}`,
		"null bool":            `{"version":1,"allow_exec":null}`,
		"whitespace entry":     `{"version":1,"allowed_servers":[" "]}`,
		"padded peer":          `{"version":1,"allowed_peers":[" 123456789"]}`,
		"control tag":          `{"version":1,"allowed_tags":["bad\n tag"]}`,
		"non-string entry":     `{"version":1,"allowed_peers":[123456789]}`,
		"non-array servers":    `{"version":1,"allowed_servers":"example.com"}`,
		"non-boolean readOnly": `{"version":1,"read_only":"false"}`,
	}
	for name, body := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := parsePolicy([]byte(body)); err == nil {
				t.Fatalf("parsePolicy(%s) accepted invalid policy", body)
			}
		})
	}

	p := mustParsePolicy(t, `{"version":1}`)
	if p.readOnly || p.allowedServers != nil || p.allowedPeers != nil || p.allowedTags != nil {
		t.Fatalf("minimal policy parsed unexpectedly: %+v", p)
	}
	full := `{
		"version": 1,
		"allowed_servers": ["Example.COM:21116"],
		"allowed_peers": ["123456789"],
		"allowed_tags": ["Prod"],
		"read_only": false,
		"allow_exec": true,
		"allow_tunnel": true,
		"allow_copy": true,
		"allow_file_mutation": true,
		"allow_screenshot": true,
		"allow_clipboard_get": true,
		"allow_clipboard_set": true,
		"allow_config_write": true,
		"allow_insecure": true
	}`
	if _, err := parsePolicy([]byte(full)); err != nil {
		t.Fatalf("full policy rejected: %v", err)
	}
}

func TestPolicyFileValidation(t *testing.T) {
	isolateCLITest(t)

	t.Run("symlink", func(t *testing.T) {
		cmd := newPolicyCommand(t)
		dir := t.TempDir()
		target := filepath.Join(dir, "target.json")
		if err := os.WriteFile(target, []byte(`{"version":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link.json")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		t.Setenv("RDC_POLICY", link)
		if _, err := loadPolicy(cmd); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("symlink policy error = %v", err)
		}
	})
	t.Run("non-regular", func(t *testing.T) {
		cmd := newPolicyCommand(t)
		dir := t.TempDir()
		t.Setenv("RDC_POLICY", dir)
		if _, err := loadPolicy(cmd); err == nil || !strings.Contains(err.Error(), "non-regular") {
			t.Fatalf("directory policy error = %v", err)
		}
	})
	t.Run("size cap", func(t *testing.T) {
		cmd := newPolicyCommand(t)
		path := filepath.Join(t.TempDir(), "large.json")
		data := make([]byte, maxPolicyBytes+1)
		for i := range data {
			data[i] = ' '
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("RDC_POLICY", path)
		if _, err := loadPolicy(cmd); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("oversized policy error = %v", err)
		}
	})
	t.Run("flag overrides env", func(t *testing.T) {
		cmd := newPolicyCommand(t)
		t.Setenv("RDC_POLICY", filepath.Join(t.TempDir(), "missing.json"))
		if err := cmd.PersistentFlags().Set("policy", writePolicyFile(t, `{"version":1}`)); err != nil {
			t.Fatal(err)
		}
		if _, err := loadPolicy(cmd); err != nil {
			t.Fatalf("flag policy did not override env: %v", err)
		}
	})
	t.Run("invalid file fails enforcement", func(t *testing.T) {
		cmd := newPolicyCommand(t)
		t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":99}`))
		if err := enforcePolicyOperation(cmd, "exec"); err == nil || !strings.Contains(err.Error(), "version") {
			t.Fatalf("invalid policy error = %v", err)
		}
	})
}

func TestPolicyOperationRules(t *testing.T) {
	p := mustParsePolicy(t, `{"version":1}`)
	for _, op := range []string{"exec", "tunnel", "copy", "file_mutation", "screenshot", "clipboard_get", "clipboard_set", "config_write"} {
		if err := p.checkOperation(op); err != nil {
			t.Errorf("default policy denied %s: %v", op, err)
		}
	}
	if err := p.checkOperation("insecure"); err == nil || !strings.Contains(err.Error(), "insecure") {
		t.Fatalf("insecure must default to denied, got %v", err)
	}
	if err := p.checkOperation("bogus"); err == nil || !strings.Contains(err.Error(), "unknown operation") {
		t.Fatalf("unknown operation error = %v", err)
	}

	for _, tc := range []struct {
		field string
		op    string
	}{
		{"allow_exec", "exec"},
		{"allow_tunnel", "tunnel"},
		{"allow_copy", "copy"},
		{"allow_file_mutation", "file_mutation"},
		{"allow_screenshot", "screenshot"},
		{"allow_clipboard_get", "clipboard_get"},
		{"allow_clipboard_set", "clipboard_set"},
		{"allow_config_write", "config_write"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			p := mustParsePolicy(t, `{"version":1,"`+tc.field+`":false}`)
			if err := p.checkOperation(tc.op); err == nil || !strings.Contains(err.Error(), "denied by policy") {
				t.Fatalf("%s=false did not deny %s: %v", tc.field, tc.op, err)
			}
		})
	}
	if p := mustParsePolicy(t, `{"version":1,"allow_insecure":true}`); p.checkOperation("insecure") != nil {
		t.Fatal("allow_insecure=true did not allow insecure")
	}
	if p := mustParsePolicy(t, `{"version":1,"allow_insecure":false}`); p.checkOperation("insecure") == nil {
		t.Fatal("allow_insecure=false allowed insecure")
	}
}

func TestPolicyReadOnlyRules(t *testing.T) {
	p := mustParsePolicy(t, `{"version":1,"read_only":true,"allow_screenshot":true,"allow_clipboard_get":true}`)
	for _, op := range []string{"exec", "tunnel", "copy", "file_mutation", "clipboard_set", "config_write", "EXEC", "Config_Write"} {
		if err := p.checkOperation(op); err == nil || !strings.Contains(err.Error(), "read_only") {
			t.Errorf("read_only did not deny %q: %v", op, err)
		}
	}
	for _, op := range []string{"screenshot", "clipboard_get"} {
		if err := p.checkOperation(op); err != nil {
			t.Errorf("read_only denied read-only operation %q: %v", op, err)
		}
	}
}

func TestPolicyTargetRules(t *testing.T) {
	cfg := &config.Config{
		Tags: map[string][]string{
			"111111111": {"Prod"},
			"222222222": {"staging"},
		},
	}
	t.Run("servers normalized", func(t *testing.T) {
		p := mustParsePolicy(t, `{"version":1,"allowed_servers":["Example.COM"]}`)
		for _, server := range []string{"example.com", "EXAMPLE.com:21116", "example.com:21116"} {
			if err := p.checkServer(server); err != nil {
				t.Errorf("server %q denied: %v", server, err)
			}
		}
		if err := p.checkServer("other.example"); err == nil {
			t.Fatal("disallowed server allowed")
		}
	})
	t.Run("peers exact", func(t *testing.T) {
		p := mustParsePolicy(t, `{"version":1,"allowed_peers":["111111111"]}`)
		if err := p.checkPeer(cfg, "111111111"); err != nil {
			t.Fatalf("allowed peer denied: %v", err)
		}
		if err := p.checkPeer(cfg, "222222222"); err == nil {
			t.Fatal("unlisted peer allowed")
		}
	})
	t.Run("tags case insensitive", func(t *testing.T) {
		p := mustParsePolicy(t, `{"version":1,"allowed_tags":["prod"]}`)
		if err := p.checkPeer(cfg, "111111111"); err != nil {
			t.Fatalf("peer with matching tag denied: %v", err)
		}
		if err := p.checkPeer(cfg, "222222222"); err == nil {
			t.Fatal("peer without matching tag allowed")
		}
	})
	t.Run("peers or tags", func(t *testing.T) {
		p := mustParsePolicy(t, `{"version":1,"allowed_peers":["333333333"],"allowed_tags":["PROD"]}`)
		if err := p.checkPeer(cfg, "333333333"); err != nil {
			t.Fatalf("peer matching allowed_peers denied: %v", err)
		}
		if err := p.checkPeer(cfg, "111111111"); err != nil {
			t.Fatalf("peer matching allowed_tags denied: %v", err)
		}
		if err := p.checkPeer(cfg, "222222222"); err == nil {
			t.Fatal("peer matching neither list allowed")
		}
	})
	t.Run("no lists allows any peer", func(t *testing.T) {
		p := mustParsePolicy(t, `{"version":1}`)
		if err := p.checkPeer(cfg, "999999999"); err != nil {
			t.Fatalf("unrestricted peer denied: %v", err)
		}
	})
	t.Run("server checked with peer", func(t *testing.T) {
		p := mustParsePolicy(t, `{"version":1,"allowed_servers":["allowed.example"],"allowed_peers":["111111111"]}`)
		if err := p.checkServer("blocked.example"); err == nil {
			t.Fatal("blocked server allowed")
		}
		if err := p.checkPeer(cfg, "111111111"); err != nil {
			t.Fatalf("peer denied unexpectedly: %v", err)
		}
	})
}

func TestPolicyFacadeUsesEnvAndConfig(t *testing.T) {
	isolateCLITest(t)
	cmd := newPolicyCommand(t)
	t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allowed_servers":["good.example"],"allowed_peers":["111111111"]}`))
	cfg := &config.Config{Tags: map[string][]string{"111111111": {"prod"}}, Peers: map[string]config.Peer{"111111111": {Password: "fixture-secret-canary"}}}
	if err := enforcePolicyTarget(cmd, cfg, "111111111", "good.example"); err != nil {
		t.Fatalf("allowed target denied: %v", err)
	}
	if err := enforcePolicyTarget(cmd, cfg, "222222222", "good.example"); err == nil || strings.Contains(err.Error(), "fixture-secret-canary") {
		t.Fatalf("denied peer error = %v", err)
	}
	if err := enforcePolicyServer(cmd, "bad.example"); err == nil {
		t.Fatal("disallowed server allowed")
	}
	if err := enforcePolicyOperation(cmd, "exec"); err != nil {
		t.Fatalf("default operation denied: %v", err)
	}
}

func TestPolicyConfigWritesDeniedBeforeMutation(t *testing.T) {
	configBody := "[peers.\"123456789\"]\nname = \"laboratory\"\npassword = \"original-secret-canary\"\n"
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"connect", []string{"connect", "123456789", "--password", "replacement-secret-canary"}},
		{"disconnect", []string{"disconnect", "123456789"}},
		{"auth set", []string{"auth", "set", "token-secret-canary"}},
		{"auth logout", []string{"auth", "logout"}},
		{"auth import-gui", []string{"auth", "import-gui"}},
		{"import-gui", []string{"import-gui", "--source", "."}},
		{"tag add", []string{"tag", "add", "123456789", "prod"}},
		{"tag rm", []string{"tag", "rm", "123456789", "prod"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateCLITest(t)
			configPath := config.Path()
			if err := os.WriteFile(configPath, []byte(configBody), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"read_only":true}`))
			_, err := runCLI(t, tc.args...)
			if err == nil || !strings.Contains(err.Error(), "config_write") || !strings.Contains(err.Error(), "read_only") {
				t.Fatalf("error = %v, want config_write policy denial", err)
			}
			for _, secret := range []string{"replacement-secret-canary", "token-secret-canary", "original-secret-canary"} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("policy error leaked %q: %v", secret, err)
				}
			}
			after, readErr := os.ReadFile(configPath)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if string(after) != configBody {
				t.Fatalf("config mutated despite policy denial: %q", after)
			}
		})
	}
}

func TestPolicyTargetsWiredIntoCommands(t *testing.T) {
	t.Run("allowed peers and tags", func(t *testing.T) {
		isolateCLITest(t)
		cfg := &config.Config{
			Peers: map[string]config.Peer{
				"111111111": {Name: "prod-one", Password: "secret-one-canary"},
				"222222222": {Name: "stage-two", Password: "secret-two-canary"},
			},
			Tags: map[string][]string{"111111111": {"Prod"}},
		}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allowed_peers":["333333333"],"allowed_tags":["prod"]}`))
		_, err := runCLI(t, "rename", "222222222", "/work/file", "new")
		if err == nil || !strings.Contains(err.Error(), "not allowed by policy") {
			t.Fatalf("unlisted peer error = %v", err)
		}
		if strings.Contains(err.Error(), "secret-two-canary") {
			t.Fatalf("policy error leaked password: %v", err)
		}
		_, err = runCLI(t, "rename", "111111111", "/work/file", "new")
		if err == nil || !strings.Contains(err.Error(), "--overwrite") {
			t.Fatalf("tagged peer should pass policy and fail overwrite validation, got %v", err)
		}
	})

	t.Run("devices server", func(t *testing.T) {
		isolateCLITest(t)
		cfg := &config.Config{Server: "blocked.example", Peers: map[string]config.Peer{"111111111": {}}}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allowed_servers":["allowed.example"]}`))
		_, err := runCLI(t, "devices")
		if err == nil || !strings.Contains(err.Error(), "server is not allowed by policy") {
			t.Fatalf("devices server policy error = %v", err)
		}
	})

	t.Run("insecure default deny and opt in", func(t *testing.T) {
		isolateCLITest(t)
		cfg := &config.Config{Peers: map[string]config.Peer{"123456789": {}}}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1}`))
		_, err := runCLI(t, "cp", "123456789", "local", "/remote", "--direction", "up", "--yes")
		if err == nil || !strings.Contains(err.Error(), "insecure") || !strings.Contains(err.Error(), "denied") {
			t.Fatalf("insecure denial error = %v", err)
		}
		cmd := newPolicyCommand(t)
		t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1}`))
		if err := cmd.PersistentFlags().Set("yes", "true"); err != nil {
			t.Fatal(err)
		}
		if _, err := dialOptsChecked(cmd, "123456789", "", pb.ConnType_DEFAULT_CONN); err == nil || !strings.Contains(err.Error(), "insecure") {
			t.Fatalf("dialOptsChecked insecure error = %v", err)
		}
		t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allow_insecure":true}`))
		opts, err := dialOptsChecked(cmd, "123456789", "", pb.ConnType_DEFAULT_CONN)
		if err != nil || !opts.Yes {
			t.Fatalf("allow_insecure=true opts=%+v err=%v", opts, err)
		}
		_, err = runCLI(t, "cp", "123456789", "local", "/remote", "--direction", "up", "--yes")
		if err == nil || !strings.Contains(err.Error(), "--overwrite") {
			t.Fatalf("allow_insecure should reach upload validation, got %v", err)
		}
	})
}

func TestPolicyOperationsDeniedBeforeDialing(t *testing.T) {
	isolateCLITest(t)
	cfg := &config.Config{Peers: map[string]config.Peer{"123456789": {}}, Tags: map[string][]string{}}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "shot.png")
	for _, tc := range []struct {
		name   string
		body   string
		args   []string
		opName string
	}{
		{"copy", `{"version":1,"allow_copy":false}`, []string{"cp", "123456789", "local", "/remote", "--direction", "down"}, "copy"},
		{"file_mutation", `{"version":1,"allow_file_mutation":false}`, []string{"rm", "123456789", "/work/file", "--force"}, "file_mutation"},
		{"screenshot", `{"version":1,"allow_screenshot":false}`, []string{"screenshot", "123456789", "--output", output}, "screenshot"},
		{"clipboard_get", `{"version":1,"allow_clipboard_get":false}`, []string{"clipboard", "get", "123456789"}, "clipboard_get"},
		{"clipboard_set", `{"version":1,"read_only":true}`, []string{"clipboard", "set", "123456789", "text"}, "clipboard_set"},
		{"tunnel", `{"version":1,"allow_tunnel":false}`, []string{"tunnel", "123456789", "-L", "8080:localhost:80"}, "tunnel"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("RDC_POLICY", writePolicyFile(t, tc.body))
			_, err := runCLI(t, tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.opName) || !strings.Contains(err.Error(), "denied") {
				t.Fatalf("error = %v, want denial for %s", err, tc.opName)
			}
		})
	}
}

func TestPolicyAPIServerScopeAndEnforcement(t *testing.T) {
	p := mustParsePolicy(t, `{"version":1,"allowed_servers":["api.example.com:443","api2.example.com:8443","127.0.0.1:80","[::1]:443"]}`)
	for _, raw := range []string{
		"https://api.example.com",
		"https://API.EXAMPLE.COM:443/some/path",
		"https://api2.example.com:8443",
		"http://127.0.0.1",
		"https://[::1]",
	} {
		if err := p.checkAPIServer(raw); err != nil {
			t.Errorf("allowed API server %q denied: %v", raw, err)
		}
	}
	for _, raw := range []string{
		"http://api.example.com",
		"https://api.example.com:8443",
		"https://api2.example.com",
		"http://[::1]",
		"://malformed",
		"ftp://api.example.com:443",
	} {
		if err := p.checkAPIServer(raw); err == nil || !strings.Contains(err.Error(), "api server is not allowed") {
			t.Errorf("disallowed API server %q error = %v", raw, err)
		}
	}
	if err := p.checkAPIServer(""); err != nil {
		t.Fatalf("empty API server (local source) denied: %v", err)
	}
	unrestricted := mustParsePolicy(t, `{"version":1}`)
	if err := unrestricted.checkAPIServer("https://anything.example"); err != nil {
		t.Fatalf("unrestricted policy denied API server: %v", err)
	}

	isolateCLITest(t)
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		io.WriteString(w, `[]`)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allowed_servers":["rendezvous.example"]}`))
	cmd := newPolicyCommand(t)
	if err := enforcePolicyAPIServer(cmd, srv.URL); err == nil || !strings.Contains(err.Error(), "api server is not allowed") {
		t.Fatalf("enforcePolicyAPIServer error = %v", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("policy helper contacted API server %d times", requests.Load())
	}
	scope, ok := apiServerScope(srv.URL)
	if !ok {
		t.Fatalf("apiServerScope(%q) failed", srv.URL)
	}
	if err := cmd.PersistentFlags().Set("policy", writePolicyFile(t, `{"version":1,"allowed_servers":["`+scope+`"]}`)); err != nil {
		t.Fatal(err)
	}
	if err := enforcePolicyAPIServer(cmd, srv.URL); err != nil {
		t.Fatalf("explicitly allowed API server denied: %v", err)
	}
}

func TestPolicyImportGuiPreflightDeniesWholeImport(t *testing.T) {
	writePeer := func(t *testing.T, dir, name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	baseConfig := func(t *testing.T) []byte {
		t.Helper()
		cfg := &config.Config{
			Peers: map[string]config.Peer{"111": {Name: "known", Password: "known-secret"}},
			Tags:  map[string][]string{"111": {"prod"}},
		}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(config.Path())
		if err != nil {
			t.Fatal(err)
		}
		return data
	}

	t.Run("allowed_tags_cannot_be_granted_by_import", func(t *testing.T) {
		isolateCLITest(t)
		before := baseConfig(t)
		peersDir := t.TempDir()
		writePeer(t, peersDir, "999.toml", "password = [48, 48, 65]\n[info]\nhostname = \"prod\"\n")
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		t.Setenv("RDC_AUDIT_LOG", auditPath)
		t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allowed_tags":["prod"]}`))
		_, err := runCLI(t, "import-gui", "--source", peersDir)
		if err == nil || !strings.Contains(err.Error(), "not allowed by policy") {
			t.Fatalf("import error = %v, want policy denial", err)
		}
		after, readErr := os.ReadFile(config.Path())
		if readErr != nil {
			t.Fatal(readErr)
		}
		if !bytes.Equal(before, after) {
			t.Fatalf("config changed on denied import:\nbefore=%q\nafter=%q", before, after)
		}
		events := readAuditEvents(t, auditPath)
		if len(events) != 1 || events[0]["action"] != "import_gui" || events[0]["outcome"] != "denied" {
			t.Fatalf("audit events = %v, want one denied import_gui event", events)
		}
	})

	t.Run("allowed_peers_restriction", func(t *testing.T) {
		isolateCLITest(t)
		before := baseConfig(t)
		peersDir := t.TempDir()
		writePeer(t, peersDir, "999.toml", "password = [48, 48, 65]\n[info]\nplatform = \"Linux\"\n")
		t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allowed_peers":["111"]}`))
		_, err := runCLI(t, "import-gui", "--source", peersDir)
		if err == nil || !strings.Contains(err.Error(), "not allowed by policy") {
			t.Fatalf("import error = %v, want policy denial", err)
		}
		after, readErr := os.ReadFile(config.Path())
		if readErr != nil {
			t.Fatal(readErr)
		}
		if !bytes.Equal(before, after) {
			t.Fatalf("config changed on denied import: %q", after)
		}
	})

	t.Run("stale_encoded_migration_restricted", func(t *testing.T) {
		isolateCLITest(t)
		const stale = "base64_MTkyLjE2OC4xLjU6MjExMTg="
		const finalID = "192.168.1.5:21118"
		cfg := &config.Config{
			Peers: map[string]config.Peer{stale: {Name: "encoded", Password: "old-secret"}},
		}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		before, err := os.ReadFile(config.Path())
		if err != nil {
			t.Fatal(err)
		}
		peersDir := t.TempDir()
		writePeer(t, peersDir, stale+".toml", "password = [48, 48, 65]\n[info]\nplatform = \"Linux\"\n")
		t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allowed_peers":["`+finalID+`"]}`))
		_, err = runCLI(t, "import-gui", "--source", peersDir)
		if err == nil || !strings.Contains(err.Error(), "not allowed by policy") {
			t.Fatalf("import error = %v, want stale ID denial", err)
		}
		after, readErr := os.ReadFile(config.Path())
		if readErr != nil {
			t.Fatal(readErr)
		}
		if !bytes.Equal(before, after) {
			t.Fatalf("config changed on denied migration: %q", after)
		}
	})
}

func assertNoTCPConnection(t *testing.T, listener net.Listener, wait time.Duration) {
	t.Helper()
	tcp, ok := listener.(*net.TCPListener)
	if !ok {
		t.Fatalf("listener is %T, want TCP listener", listener)
	}
	if err := tcp.SetDeadline(time.Now().Add(wait)); err != nil {
		t.Fatal(err)
	}
	conn, err := tcp.Accept()
	if err == nil {
		conn.Close()
		t.Fatal("unexpected network connection")
	}
	if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("Accept error = %v, want timeout (no connection)", err)
	}
}

func TestPolicyDiscoveryDeniedBeforeNetwork(t *testing.T) {
	newAPIServer := func(t *testing.T) (*httptest.Server, *atomic.Int64) {
		t.Helper()
		var requests atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/api/login" {
				io.WriteString(w, `{"access_token":"fixture-token"}`)
				return
			}
			io.WriteString(w, `[{"id":"999","name":"api-peer","tags":["prod"]}]`)
		}))
		t.Cleanup(srv.Close)
		return srv, &requests
	}

	t.Run("tag ls API server denied", func(t *testing.T) {
		isolateCLITest(t)
		srv, requests := newAPIServer(t)
		cfg := &config.Config{
			Server:      "rendezvous.example",
			APIServer:   srv.URL,
			APIUsername: "user",
			APIPassword: "api-secret",
			Peers:       map[string]config.Peer{"111": {}},
		}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		t.Setenv("RDC_AUDIT_LOG", auditPath)
		t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allowed_servers":["rendezvous.example"]}`))
		_, err := runCLI(t, "tag", "ls")
		if err == nil || !strings.Contains(err.Error(), "api server is not allowed by policy") {
			t.Fatalf("tag ls error = %v", err)
		}
		if requests.Load() != 0 {
			t.Fatalf("tag ls made %d API requests despite policy denial", requests.Load())
		}
		events := readAuditEvents(t, auditPath)
		if len(events) != 1 || events[0]["action"] != "tag_ls" || events[0]["outcome"] != "denied" {
			t.Fatalf("audit events = %v, want one denied tag_ls event", events)
		}
	})

	t.Run("tag ls rendezvous server denied", func(t *testing.T) {
		isolateCLITest(t)
		srv, requests := newAPIServer(t)
		rendezvous, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer rendezvous.Close()
		cfg := &config.Config{
			Server:    rendezvous.Addr().String(),
			APIServer: srv.URL,
			Peers:     map[string]config.Peer{"111": {}},
		}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allowed_servers":["allowed.example"]}`))
		_, err = runCLI(t, "tag", "ls")
		if err == nil || !strings.Contains(err.Error(), "server is not allowed by policy") {
			t.Fatalf("tag ls error = %v", err)
		}
		if requests.Load() != 0 {
			t.Fatalf("tag ls made %d API requests despite server denial", requests.Load())
		}
		assertNoTCPConnection(t, rendezvous, 100*time.Millisecond)
	})

	t.Run("tag ls target denied", func(t *testing.T) {
		isolateCLITest(t)
		srv, requests := newAPIServer(t)
		cfg := &config.Config{
			APIServer: srv.URL,
			Peers:     map[string]config.Peer{"111": {}},
			Tags:      map[string][]string{"111": {"prod"}},
		}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		t.Setenv("RDC_AUDIT_LOG", auditPath)
		t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allowed_peers":["222"]}`))
		_, err := runCLI(t, "tag", "ls", "111")
		if err == nil || !strings.Contains(err.Error(), "not allowed by policy") {
			t.Fatalf("tag ls error = %v", err)
		}
		if requests.Load() != 0 {
			t.Fatalf("tag ls made %d API requests despite target denial", requests.Load())
		}
		events := readAuditEvents(t, auditPath)
		if len(events) != 1 || events[0]["action"] != "tag_ls" || events[0]["outcome"] != "denied" || events[0]["peer_id"] != "111" {
			t.Fatalf("audit events = %v, want one denied tag_ls event for peer 111", events)
		}
	})

	t.Run("tag add rm API server denied", func(t *testing.T) {
		for _, op := range []string{"add", "rm"} {
			t.Run(op, func(t *testing.T) {
				isolateCLITest(t)
				srv, requests := newAPIServer(t)
				cfg := &config.Config{
					Server:      "rendezvous.example",
					APIServer:   srv.URL,
					APIUsername: "user",
					APIPassword: "api-secret",
					Peers:       map[string]config.Peer{"111": {}},
				}
				if err := cfg.Save(); err != nil {
					t.Fatal(err)
				}
				before, err := os.ReadFile(config.Path())
				if err != nil {
					t.Fatal(err)
				}
				t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allowed_servers":["rendezvous.example"]}`))
				_, err = runCLI(t, "tag", op, "111", "prod")
				if err == nil || !strings.Contains(err.Error(), "api server is not allowed by policy") {
					t.Fatalf("tag %s error = %v", op, err)
				}
				if requests.Load() != 0 {
					t.Fatalf("tag %s made %d API requests despite denial", op, requests.Load())
				}
				after, readErr := os.ReadFile(config.Path())
				if readErr != nil {
					t.Fatal(readErr)
				}
				if !bytes.Equal(before, after) {
					t.Fatalf("tag %s changed config after denial", op)
				}
			})
		}
	})

	t.Run("tag ls filters disallowed peers", func(t *testing.T) {
		isolateCLITest(t)
		cfg := &config.Config{
			Peers: map[string]config.Peer{"111": {}, "222": {}},
			Tags:  map[string][]string{"111": {"prod"}, "222": {"secret"}},
		}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allowed_peers":["111"]}`))
		out, err := runCLI(t, "tag", "ls")
		if err != nil {
			t.Fatalf("tag ls: %v", err)
		}
		if !strings.Contains(out, "111: prod") || strings.Contains(out, "222") || strings.Contains(out, "secret") {
			t.Fatalf("tag ls output leaked disallowed peer: %q", out)
		}
	})

	t.Run("devices disallowed peer not probed", func(t *testing.T) {
		isolateCLITest(t)
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		cfg := &config.Config{
			Server: listener.Addr().String(),
			Peers:  map[string]config.Peer{"123": {}},
			Tags:   map[string][]string{"123": {"prod"}},
		}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		t.Setenv("RDC_AUDIT_LOG", auditPath)
		t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allowed_peers":["999"]}`))
		out, err := runCLI(t, "devices")
		if err != nil {
			t.Fatalf("devices: %v", err)
		}
		if strings.Contains(out, "123") || strings.Contains(out, "prod") {
			t.Fatalf("devices output included disallowed peer: %q", out)
		}
		assertNoTCPConnection(t, listener, 100*time.Millisecond)
		events := readAuditEvents(t, auditPath)
		if len(events) != 2 || events[0]["action"] != "devices" || events[0]["outcome"] != "started" || events[1]["outcome"] != "success" {
			t.Fatalf("devices audit events = %v", events)
		}
	})

	t.Run("devices API server denied", func(t *testing.T) {
		isolateCLITest(t)
		srv, requests := newAPIServer(t)
		cfg := &config.Config{
			Server:      "rendezvous.example",
			APIServer:   srv.URL,
			APIUsername: "user",
			APIPassword: "api-secret",
		}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allowed_servers":["rendezvous.example"]}`))
		_, err := runCLI(t, "devices")
		if err == nil || !strings.Contains(err.Error(), "api server is not allowed by policy") {
			t.Fatalf("devices error = %v", err)
		}
		if requests.Load() != 0 {
			t.Fatalf("devices made %d API requests despite policy denial", requests.Load())
		}
	})
}

func TestPolicyCachedPerCommandPath(t *testing.T) {
	isolateCLITest(t)
	path := writePolicyFile(t, `{"version":1,"allow_exec":true}`)
	t.Setenv("RDC_POLICY", path)
	cmd := newPolicyCommand(t)
	if err := enforcePolicyOperation(cmd, "exec"); err != nil {
		t.Fatalf("first policy check: %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"version":1,"allow_exec":false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := enforcePolicyOperation(cmd, "exec"); err != nil {
		t.Fatalf("cached policy was re-read mid-command: %v", err)
	}
	fresh := newPolicyCommand(t)
	if err := enforcePolicyOperation(fresh, "exec"); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("new command did not read updated policy: %v", err)
	}
	otherPath := writePolicyFile(t, `{"version":1,"allow_exec":true}`)
	if err := cmd.PersistentFlags().Set("policy", otherPath); err != nil {
		t.Fatal(err)
	}
	if err := enforcePolicyOperation(cmd, "exec"); err != nil {
		t.Fatalf("different policy path not loaded: %v", err)
	}
}
