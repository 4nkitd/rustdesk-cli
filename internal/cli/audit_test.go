package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/4nkitd/rustdesk-cli/internal/config"
	"github.com/4nkitd/rustdesk-cli/internal/hbb"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func readAuditEvents(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.TrimSuffix(string(data), "\n")
	if text == "" {
		return nil
	}
	lines := strings.Split(text, "\n")
	events := make([]map[string]any, 0, len(lines))
	for i, line := range lines {
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			t.Fatalf("audit line %d is not valid JSON: %q: %v", i+1, line, err)
		}
		events = append(events, obj)
	}
	return events
}

func TestAuditRejectsPermissiveExistingFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not enforced on Windows")
	}
	isolateCLITest(t)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, []byte("existing\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := newPolicyCommand(t)
	if err := cmd.PersistentFlags().Set("audit-log", path); err != nil {
		t.Fatal(err)
	}
	if err := writeAuditEvent(cmd, AuditEvent{Action: "x", Outcome: "success"}); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("permissive audit log error = %v, want chmod 600 remediation", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "existing\n" {
		t.Fatalf("permissive audit log changed: %q, %v", data, err)
	}
}

func TestAuditShortOverlappingSecretsDoNotCorruptEnumsOrAmplify(t *testing.T) {
	isolateCLITest(t)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	cmd := newPolicyCommand(t)
	if err := cmd.PersistentFlags().Set("audit-log", path); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"s", "u", "c", "a", "d", "e", "r", "t"} {
		registerAuditSecret(cmd, secret)
	}
	if err := writeAuditEvent(cmd, AuditEvent{
		Action:  "exec",
		Outcome: "success",
		PeerID:  "peer-acde",
		Server:  "server-success.example:21116",
		Error:   strings.Repeat("acrtde", 200),
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 4096 {
		t.Fatalf("audit redaction amplified record to %d bytes", len(raw))
	}
	events := readAuditEvents(t, path)
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	if events[0]["action"] != "exec" || events[0]["outcome"] != "success" {
		t.Fatalf("trusted enum corrupted by secret redaction: %v", events[0])
	}
	if errText, _ := events[0]["error"].(string); len(errText) > maxAuditErrorBytes {
		t.Fatalf("error field length = %d, want <= %d", len(errText), maxAuditErrorBytes)
	}
}

func TestAuditEventFormatAppendAndSanitize(t *testing.T) {
	isolateCLITest(t)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	cmd := newPolicyCommand(t)
	if err := cmd.PersistentFlags().Set("audit-log", path); err != nil {
		t.Fatal(err)
	}
	code := 7
	longErr := "line1\nline2\t\x01" + strings.Repeat("x", 600)
	if err := writeAuditEvent(cmd, AuditEvent{
		Action:     "fixture",
		PeerID:     "123456789",
		Server:     "https://user:server-secret@example.com:21116/?token=query-secret",
		Outcome:    "failure",
		ExitCode:   &code,
		Error:      longErr,
		DurationMS: 42,
	}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("audit log mode = %04o, want 0600", info.Mode().Perm())
	}
	if err := writeAuditEvent(cmd, AuditEvent{Action: "second", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	events := readAuditEvents(t, path)
	if len(events) != 2 {
		t.Fatalf("audit events = %d, want 2", len(events))
	}
	first := events[0]
	if first["version"] != float64(1) {
		t.Fatalf("version = %v", first["version"])
	}
	timeText, _ := first["time"].(string)
	parsed, err := time.Parse(time.RFC3339Nano, timeText)
	if err != nil || !strings.HasSuffix(timeText, "Z") || parsed.IsZero() {
		t.Fatalf("time = %q, err = %v", timeText, err)
	}
	if first["action"] != "fixture" || first["peer_id"] != "123456789" || first["outcome"] != "failure" || first["exit_code"] != float64(7) || first["duration_ms"] != float64(42) {
		t.Fatalf("first event = %v", first)
	}
	server, _ := first["server"].(string)
	if strings.Contains(server, "server-secret") || strings.Contains(server, "query-secret") {
		t.Fatalf("server leaked credentials: %q", server)
	}
	errText, _ := first["error"].(string)
	if len(errText) > maxAuditErrorBytes || len(errText) == 0 {
		t.Fatalf("error length = %d, want 1..%d", len(errText), maxAuditErrorBytes)
	}
	if strings.ContainsAny(errText, "\n\r\t\x01") || !strings.Contains(errText, "line1 line2") {
		t.Fatalf("error not sanitized: %q", errText)
	}
	if strings.Count(string(raw), "\n") != 2 || strings.Contains(string(raw), "query-secret") || strings.Contains(string(raw), "server-secret") {
		t.Fatalf("raw audit log has unexpected newlines or secrets: %q", raw)
	}
	if second := events[1]; second["action"] != "second" || second["outcome"] != "success" {
		t.Fatalf("second event = %v", second)
	}
}

func TestAuditRejectsSymlinkAndInvalidPaths(t *testing.T) {
	isolateCLITest(t)
	cmd := newPolicyCommand(t)

	setPath := func(t *testing.T, path string) {
		t.Helper()
		if err := cmd.PersistentFlags().Set("audit-log", path); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target.jsonl")
		if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link.jsonl")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		setPath(t, link)
		if err := writeAuditEvent(cmd, AuditEvent{Action: "x", Outcome: "success"}); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("symlink audit error = %v", err)
		}
		data, err := os.ReadFile(target)
		if err != nil || string(data) != "keep" {
			t.Fatalf("symlink target changed: %q, %v", data, err)
		}
	})
	t.Run("directory", func(t *testing.T) {
		setPath(t, t.TempDir())
		if err := writeAuditEvent(cmd, AuditEvent{Action: "x", Outcome: "success"}); err == nil || !strings.Contains(err.Error(), "non-regular") {
			t.Fatalf("directory audit error = %v", err)
		}
	})
	t.Run("missing parent", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "missing", "audit.jsonl")
		setPath(t, path)
		if err := writeAuditEvent(cmd, AuditEvent{Action: "x", Outcome: "success"}); err == nil || !strings.Contains(err.Error(), "parent") {
			t.Fatalf("missing parent error = %v", err)
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("audit file created without parent: %v", err)
		}
	})
	t.Run("parent is file", func(t *testing.T) {
		dir := t.TempDir()
		parent := filepath.Join(dir, "parent")
		if err := os.WriteFile(parent, []byte("file"), 0o600); err != nil {
			t.Fatal(err)
		}
		setPath(t, filepath.Join(parent, "audit.jsonl"))
		if err := writeAuditEvent(cmd, AuditEvent{Action: "x", Outcome: "success"}); err == nil || !strings.Contains(err.Error(), "not a directory") {
			t.Fatalf("file parent error = %v", err)
		}
	})
}

func TestAuditConcurrentWrites(t *testing.T) {
	isolateCLITest(t)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	cmd := newPolicyCommand(t)
	if err := cmd.PersistentFlags().Set("audit-log", path); err != nil {
		t.Fatal(err)
	}
	const workers = 16
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errCh <- writeAuditEvent(cmd, AuditEvent{Action: fmt.Sprintf("worker-%d", i), Outcome: "success"})
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}
	events := readAuditEvents(t, path)
	if len(events) != workers {
		t.Fatalf("audit events = %d, want %d", len(events), workers)
	}
	seen := map[string]bool{}
	for _, event := range events {
		action, _ := event["action"].(string)
		if seen[action] {
			t.Fatalf("duplicate action %q", action)
		}
		seen[action] = true
	}
}

func TestAuditRedactsSecrets(t *testing.T) {
	isolateCLITest(t)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	configCanary := "config-token-canary-1234"
	peerCanary := "peer-password-canary-1234"
	apiCanary := "api-password-canary-1234"
	envPassword := "env-password-canary-1234"
	envToken := "env-token-canary-1234"
	envOTP := "env-otp-canary-1234"
	flagPassword := "flag-password-canary-1234"
	cfg := &config.Config{
		AccessToken: configCanary,
		APIPassword: apiCanary,
		Peers:       map[string]config.Peer{"123456789": {Password: peerCanary}},
	}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RDC_AUDIT_LOG", path)
	t.Setenv("RDC_PASSWORD", envPassword)
	t.Setenv("RDC_TOKEN", envToken)
	t.Setenv("RDC_OTP", envOTP)
	cmd := newPolicyCommand(t)
	if err := cmd.PersistentFlags().Set("password", flagPassword); err != nil {
		t.Fatal(err)
	}
	secrets := []string{configCanary, peerCanary, apiCanary, envPassword, envToken, envOTP, flagPassword}
	eventErr := strings.Join(secrets, " ") + "\nstillhere"
	if err := writeAuditEvent(cmd, AuditEvent{Action: "secret-test", Outcome: "failure", Error: eventErr}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("audit log leaked secret %q: %s", secret, raw)
		}
	}
	if !strings.Contains(string(raw), "[redacted]") {
		t.Fatalf("audit log did not mark redaction: %s", raw)
	}
}

func TestAuditCommandConnectAndAuthNeverLogSecrets(t *testing.T) {
	isolateCLITest(t)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("RDC_AUDIT_LOG", auditPath)
	passwordCanary := "connect-password-canary-1234"
	if _, err := runCLI(t, "connect", "123456789", "--password", passwordCanary); err != nil {
		t.Fatalf("connect: %v", err)
	}
	tokenCanary := "auth-token-canary-5678"
	if _, err := runCLI(t, "auth", "set", tokenCanary); err != nil {
		t.Fatalf("auth set: %v", err)
	}
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), passwordCanary) || strings.Contains(string(raw), tokenCanary) {
		t.Fatalf("audit log leaked a credential: %s", raw)
	}
	events := readAuditEvents(t, auditPath)
	actions := map[string]map[string]any{}
	for _, event := range events {
		action, _ := event["action"].(string)
		actions[action] = event
	}
	for _, action := range []string{"connect", "auth_set"} {
		event, ok := actions[action]
		if !ok || event["outcome"] != "success" {
			t.Fatalf("missing successful audit event for %s: %v", action, events)
		}
	}
	if actions["connect"]["peer_id"] != "123456789" {
		t.Fatalf("connect peer_id = %v", actions["connect"]["peer_id"])
	}
}

func TestAuditCommandSuccessEvents(t *testing.T) {
	home := isolateCLITest(t)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("RDC_AUDIT_LOG", auditPath)
	cfg := &config.Config{Peers: map[string]config.Peer{"123456789": {}}}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"connect", "123456789", "--password", "fixture-password"},
		{"disconnect", "123456789"},
		{"auth", "set", "fixture-token"},
		{"auth", "logout"},
		{"tag", "add", "123456789", "prod"},
		{"tag", "rm", "123456789", "prod"},
	} {
		if _, err := runCLI(t, args...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}

	guiDir := filepath.Join(home, ".config", "rustdesk")
	if runtime.GOOS == "windows" {
		guiDir = filepath.Join(home, "AppData", "Roaming", "RustDesk", "config")
	}
	if err := os.MkdirAll(guiDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(guiDir, "RustDesk_local.toml"), []byte("[options]\naccess_token = 'fixture-gui-token'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, "auth", "import-gui"); err != nil {
		t.Fatalf("auth import-gui: %v", err)
	}
	peersDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(peersDir, "111.toml"), []byte("password = [48, 48, 65]\n[info]\nplatform = \"Linux\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, "import-gui", "--source", peersDir); err != nil {
		t.Fatalf("import-gui: %v", err)
	}

	events := readAuditEvents(t, auditPath)
	byAction := map[string]map[string]any{}
	for _, event := range events {
		action, _ := event["action"].(string)
		byAction[action] = event
	}
	for _, action := range []string{"connect", "disconnect", "auth_set", "auth_logout", "tag_add", "tag_rm", "auth_import_gui", "import_gui"} {
		event, ok := byAction[action]
		if !ok || event["outcome"] != "success" {
			t.Errorf("missing success event for %s: %v", action, events)
		}
	}
}

func TestAuditDeniedOperationEvents(t *testing.T) {
	isolateCLITest(t)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("RDC_AUDIT_LOG", auditPath)
	policyPath := writePolicyFile(t, `{"version":1,"read_only":true,"allow_screenshot":false,"allow_clipboard_get":false}`)
	t.Setenv("RDC_POLICY", policyPath)
	cfg := &config.Config{Peers: map[string]config.Peer{"123456789": {}}}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "shot.png")
	cases := []struct {
		action string
		args   []string
	}{
		{"connect", []string{"connect", "123456789", "--password", "denied-secret-canary"}},
		{"cp", []string{"cp", "123456789", "local", "/remote", "--direction", "down"}},
		{"rm", []string{"rm", "123456789", "/work/file", "--force"}},
		{"screenshot", []string{"screenshot", "123456789", "--output", output}},
		{"clipboard_get", []string{"clipboard", "get", "123456789"}},
		{"clipboard_set", []string{"clipboard", "set", "123456789", "text"}},
		{"tunnel_start", []string{"tunnel", "123456789", "-L", "8080:localhost:80"}},
	}
	for _, tc := range cases {
		if _, err := runCLI(t, tc.args...); err == nil {
			t.Fatalf("%v unexpectedly succeeded", tc.args)
		}
	}
	events := readAuditEvents(t, auditPath)
	byAction := map[string]map[string]any{}
	for _, event := range events {
		action, _ := event["action"].(string)
		byAction[action] = event
	}
	for _, tc := range cases {
		event, ok := byAction[tc.action]
		if !ok {
			t.Errorf("missing denied event for %s: %v", tc.action, events)
			continue
		}
		if event["outcome"] != "denied" {
			t.Errorf("%s outcome = %v, want denied", tc.action, event["outcome"])
		}
		errText, _ := event["error"].(string)
		if errText == "" || strings.Contains(errText, "denied-secret-canary") {
			t.Errorf("%s error = %q", tc.action, errText)
		}
	}
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "denied-secret-canary") {
		t.Fatalf("audit log leaked password: %s", raw)
	}
}

func TestAuditWriteFailureReturnedToCaller(t *testing.T) {
	isolateCLITest(t)
	badPath := filepath.Join(t.TempDir(), "missing", "audit.jsonl")
	t.Setenv("RDC_AUDIT_LOG", badPath)
	_, err := runCLI(t, "auth", "set", "fixture-token")
	if err == nil || !strings.Contains(err.Error(), "audit-log") {
		t.Fatalf("audit write failure was not returned: %v", err)
	}
}

type invalidAuditPath struct {
	name string
	path string
}

func invalidAuditPaths(t *testing.T) []invalidAuditPath {
	t.Helper()
	dir := t.TempDir()
	paths := []invalidAuditPath{
		{"missing parent", filepath.Join(dir, "missing", "audit.jsonl")},
	}
	if runtime.GOOS != "windows" {
		permissive := filepath.Join(dir, "permissive.jsonl")
		if err := os.WriteFile(permissive, []byte(""), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(permissive, 0o644); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, invalidAuditPath{"0644 file", permissive})
		target := filepath.Join(dir, "target.jsonl")
		if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link.jsonl")
		if err := os.Symlink(target, link); err == nil {
			paths = append(paths, invalidAuditPath{"symlink", link})
		}
	}
	return paths
}

func TestAuditBeginFailsClosedBeforeConnectMutation(t *testing.T) {
	for _, bad := range invalidAuditPaths(t) {
		t.Run(bad.name, func(t *testing.T) {
			isolateCLITest(t)
			cfg := &config.Config{Peers: map[string]config.Peer{"123456789": {Name: "saved", Password: "original-secret"}}}
			if err := cfg.Save(); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(config.Path())
			if err != nil {
				t.Fatal(err)
			}
			_, err = runCLI(t, "--audit-log", bad.path, "connect", "123456789", "--password", "replacement-secret")
			if err == nil || !strings.Contains(err.Error(), "audit-log") {
				t.Fatalf("connect error = %v, want audit-log failure", err)
			}
			after, readErr := os.ReadFile(config.Path())
			if readErr != nil {
				t.Fatal(readErr)
			}
			if string(after) != string(before) {
				t.Fatalf("connect mutated config despite audit failure:\nbefore=%q\nafter=%q", before, after)
			}
		})
	}
}

func TestAuditBeginFailsClosedBeforeCpDial(t *testing.T) {
	for _, bad := range invalidAuditPaths(t) {
		t.Run(bad.name, func(t *testing.T) {
			isolateCLITest(t)
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			cfg := &config.Config{
				Server: listener.Addr().String(),
				Peers:  map[string]config.Peer{"123456789": {}},
			}
			if err := cfg.Save(); err != nil {
				t.Fatal(err)
			}
			_, err = runCLI(t, "cp", "123456789", "local", "/remote", "--direction", "down", "--timeout", "100ms", "--audit-log", bad.path)
			if err == nil || !strings.Contains(err.Error(), "audit-log") {
				t.Fatalf("cp error = %v, want audit-log failure", err)
			}
			assertNoTCPConnection(t, listener, 100*time.Millisecond)
		})
	}
}

func TestAuditStartedThenCompletionAndDeniedBeforeBegin(t *testing.T) {
	t.Run("started then completion", func(t *testing.T) {
		isolateCLITest(t)
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		t.Setenv("RDC_AUDIT_LOG", auditPath)
		cfg := &config.Config{Peers: map[string]config.Peer{"123456789": {}}}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		if _, err := runCLI(t, "connect", "123456789", "--password", "fixture-password"); err != nil {
			t.Fatalf("connect: %v", err)
		}
		events := readAuditEvents(t, auditPath)
		if len(events) != 2 {
			t.Fatalf("audit events = %d, want started+success: %v", len(events), events)
		}
		first, second := events[0], events[1]
		if first["action"] != "connect" || first["outcome"] != "started" || first["peer_id"] != "123456789" {
			t.Fatalf("started event = %v", first)
		}
		if _, ok := first["duration_ms"]; ok {
			t.Fatalf("started event must not have duration_ms: %v", first)
		}
		if _, ok := first["error"]; ok {
			t.Fatalf("started event must not have error: %v", first)
		}
		if second["action"] != "connect" || second["outcome"] != "success" || second["peer_id"] != "123456789" {
			t.Fatalf("completion event = %v", second)
		}
	})

	t.Run("denied before begin is single event", func(t *testing.T) {
		isolateCLITest(t)
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		t.Setenv("RDC_AUDIT_LOG", auditPath)
		t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"read_only":true}`))
		cfg := &config.Config{Peers: map[string]config.Peer{"123456789": {}}}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		if _, err := runCLI(t, "connect", "123456789", "--password", "fixture-password"); err == nil {
			t.Fatal("connect unexpectedly succeeded under read_only")
		}
		events := readAuditEvents(t, auditPath)
		if len(events) != 1 || events[0]["action"] != "connect" || events[0]["outcome"] != "denied" {
			t.Fatalf("audit events = %v, want one denied event", events)
		}
	})
}

func TestAuditDiscoveryCommandsSuccessEnvAndFlagPlacement(t *testing.T) {
	type argsCase struct {
		name  string
		args  func(auditPath string) []string
		env   bool
		check func(t *testing.T, events []map[string]any)
	}
	checkEvents := func(action string) func(t *testing.T, events []map[string]any) {
		return func(t *testing.T, events []map[string]any) {
			t.Helper()
			if len(events) != 2 {
				t.Fatalf("audit events = %d, want started+success: %v", len(events), events)
			}
			if events[0]["action"] != action || events[0]["outcome"] != "started" || events[1]["action"] != action || events[1]["outcome"] != "success" {
				t.Fatalf("audit events = %v, want %s started+success", events, action)
			}
			if _, ok := events[0]["duration_ms"]; ok {
				t.Fatalf("started event has duration: %v", events[0])
			}
		}
	}
	cases := []argsCase{
		{"devices_env", func(p string) []string { return []string{"devices"} }, true, checkEvents("devices")},
		{"devices_flag_before", func(p string) []string { return []string{"--audit-log", p, "devices"} }, false, checkEvents("devices")},
		{"devices_flag_after", func(p string) []string { return []string{"devices", "--audit-log", p} }, false, checkEvents("devices")},
		{"devices_search_env", func(p string) []string { return []string{"devices", "search", "x"} }, true, checkEvents("devices_search")},
		{"devices_search_flag_after", func(p string) []string { return []string{"devices", "search", "x", "--audit-log", p} }, false, checkEvents("devices_search")},
		{"tag_ls_env", func(p string) []string { return []string{"tag", "ls"} }, true, checkEvents("tag_ls")},
		{"tag_ls_flag_before", func(p string) []string { return []string{"--audit-log", p, "tag", "ls"} }, false, checkEvents("tag_ls")},
		{"tag_ls_flag_after", func(p string) []string { return []string{"tag", "ls", "--audit-log", p} }, false, checkEvents("tag_ls")},
		{"tag_ls_flag_between", func(p string) []string { return []string{"tag", "--audit-log", p, "ls"} }, false, checkEvents("tag_ls")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateCLITest(t)
			auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
			if tc.env {
				t.Setenv("RDC_AUDIT_LOG", auditPath)
			}
			cfg := &config.Config{Tags: map[string][]string{}}
			if err := cfg.Save(); err != nil {
				t.Fatal(err)
			}
			if tc.name == "tag_ls_env" || strings.HasPrefix(tc.name, "tag_ls_") {
				cfg.AddTag("123456789", "prod")
				if err := cfg.Save(); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := runCLI(t, tc.args(auditPath)...); err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			tc.check(t, readAuditEvents(t, auditPath))
		})
	}
}

func TestAuditPolicyDeniedAndWriteFailureBeforeNetwork(t *testing.T) {
	t.Run("devices policy denied", func(t *testing.T) {
		isolateCLITest(t)
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		t.Setenv("RDC_AUDIT_LOG", auditPath)
		cfg := &config.Config{Server: "blocked.example", Peers: map[string]config.Peer{"111": {}}}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allowed_servers":["allowed.example"]}`))
		_, err := runCLI(t, "devices")
		if err == nil || !strings.Contains(err.Error(), "server is not allowed by policy") {
			t.Fatalf("devices error = %v", err)
		}
		events := readAuditEvents(t, auditPath)
		if len(events) != 1 || events[0]["action"] != "devices" || events[0]["outcome"] != "denied" || events[0]["error"] == "" {
			t.Fatalf("audit events = %v", events)
		}
	})

	t.Run("devices audit failure before network", func(t *testing.T) {
		isolateCLITest(t)
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		cfg := &config.Config{Server: listener.Addr().String(), Peers: map[string]config.Peer{"123": {}}}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		badPath := filepath.Join(t.TempDir(), "missing", "audit.jsonl")
		_, err = runCLI(t, "devices", "--audit-log", badPath)
		if err == nil || !strings.Contains(err.Error(), "audit-log") {
			t.Fatalf("devices error = %v, want audit-log failure", err)
		}
		assertNoTCPConnection(t, listener, 100*time.Millisecond)
	})

	t.Run("tag ls audit failure before API", func(t *testing.T) {
		isolateCLITest(t)
		var requests atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			io.WriteString(w, `{"access_token":"fixture-token"}`)
		}))
		defer srv.Close()
		cfg := &config.Config{APIServer: srv.URL, APIUsername: "user", APIPassword: "api-secret"}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		badPath := filepath.Join(t.TempDir(), "missing", "audit.jsonl")
		_, err := runCLI(t, "tag", "ls", "--audit-log", badPath)
		if err == nil || !strings.Contains(err.Error(), "audit-log") {
			t.Fatalf("tag ls error = %v, want audit-log failure", err)
		}
		if requests.Load() != 0 {
			t.Fatalf("tag ls made %d API requests before audit failure", requests.Load())
		}
	})

	t.Run("ping policy denied and audit failure", func(t *testing.T) {
		isolateCLITest(t)
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		cfg := &config.Config{Server: listener.Addr().String(), Peers: map[string]config.Peer{"123": {}}}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		t.Setenv("RDC_AUDIT_LOG", auditPath)
		t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allowed_peers":["999"]}`))
		_, err = runCLI(t, "ping", "123")
		if err == nil || !strings.Contains(err.Error(), "not allowed by policy") {
			t.Fatalf("ping error = %v", err)
		}
		events := readAuditEvents(t, auditPath)
		if len(events) != 1 || events[0]["action"] != "ping" || events[0]["outcome"] != "denied" || events[0]["peer_id"] != "123" {
			t.Fatalf("ping audit events = %v", events)
		}
		assertNoTCPConnection(t, listener, 100*time.Millisecond)

		isolateCLITest(t)
		listener2, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener2.Close()
		cfg = &config.Config{Server: listener2.Addr().String(), Peers: map[string]config.Peer{"123": {}}}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		badPath := filepath.Join(t.TempDir(), "missing", "audit.jsonl")
		_, err = runCLI(t, "ping", "123", "--timeout", "100ms", "--audit-log", badPath)
		if err == nil || !strings.Contains(err.Error(), "audit-log") {
			t.Fatalf("ping error = %v, want audit-log failure", err)
		}
		assertNoTCPConnection(t, listener2, 100*time.Millisecond)
	})

	t.Run("ls policy denied and audit failure", func(t *testing.T) {
		isolateCLITest(t)
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		cfg := &config.Config{Server: listener.Addr().String(), Peers: map[string]config.Peer{"123": {}}}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		t.Setenv("RDC_AUDIT_LOG", auditPath)
		t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allowed_peers":["999"]}`))
		_, err = runCLI(t, "ls", "123")
		if err == nil || !strings.Contains(err.Error(), "not allowed by policy") {
			t.Fatalf("ls error = %v", err)
		}
		events := readAuditEvents(t, auditPath)
		if len(events) != 1 || events[0]["action"] != "ls" || events[0]["outcome"] != "denied" || events[0]["peer_id"] != "123" {
			t.Fatalf("ls audit events = %v", events)
		}
		assertNoTCPConnection(t, listener, 100*time.Millisecond)

		isolateCLITest(t)
		listener2, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener2.Close()
		cfg = &config.Config{Server: listener2.Addr().String(), Peers: map[string]config.Peer{"123": {}}}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		badPath := filepath.Join(t.TempDir(), "missing", "audit.jsonl")
		_, err = runCLI(t, "ls", "123", "--timeout", "100ms", "--audit-log", badPath)
		if err == nil || !strings.Contains(err.Error(), "audit-log") {
			t.Fatalf("ls error = %v, want audit-log failure", err)
		}
		assertNoTCPConnection(t, listener2, 100*time.Millisecond)
	})

	t.Run("tag ls policy denied", func(t *testing.T) {
		isolateCLITest(t)
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		t.Setenv("RDC_AUDIT_LOG", auditPath)
		cfg := &config.Config{Peers: map[string]config.Peer{"123": {}}}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allowed_servers":["allowed.example"]}`))
		cfg.Server = "blocked.example"
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		_, err := runCLI(t, "tag", "ls")
		if err == nil || !strings.Contains(err.Error(), "server is not allowed by policy") {
			t.Fatalf("tag ls error = %v", err)
		}
		events := readAuditEvents(t, auditPath)
		if len(events) != 1 || events[0]["action"] != "tag_ls" || events[0]["outcome"] != "denied" {
			t.Fatalf("tag ls audit events = %v", events)
		}
	})
}

func TestAuditPingSuccessEvent(t *testing.T) {
	isolateCLITest(t)
	var listener net.Listener
	var serverPort int
	for attempt := 0; attempt < 20; attempt++ {
		base, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := base.Addr().(*net.TCPAddr).Port
		if port <= 1 {
			base.Close()
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port-1))
		base.Close()
		if err != nil {
			continue
		}
		listener, serverPort = ln, port
		break
	}
	if listener == nil {
		t.Skip("could not bind adjacent online-status ports")
	}
	defer listener.Close()
	go func() {
		for i := 0; i < 2; i++ {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			msg := readTestRendezvous(t, conn)
			if msg == nil || msg.GetOnlineRequest() == nil {
				conn.Close()
				return
			}
			resp := &pb.RendezvousMessage{
				Union: &pb.RendezvousMessage_OnlineResponse{
					OnlineResponse: &pb.OnlineResponse{States: []byte{0x80}},
				},
			}
			data, err := proto.Marshal(resp)
			if err == nil {
				_, _ = conn.Write(hbb.Encode(data))
			}
			conn.Close()
		}
	}()
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("RDC_AUDIT_LOG", auditPath)
	cfg := &config.Config{Server: fmt.Sprintf("127.0.0.1:%d", serverPort), Peers: map[string]config.Peer{"123": {}}}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, "ping", "123", "--timeout", "2s"); err != nil {
		t.Fatalf("ping: %v", err)
	}
	events := readAuditEvents(t, auditPath)
	if len(events) != 2 || events[0]["action"] != "ping" || events[0]["outcome"] != "started" || events[1]["outcome"] != "success" {
		t.Fatalf("ping audit events = %v", events)
	}
	if events[0]["peer_id"] != "123" || events[0]["server"] == "" {
		t.Fatalf("ping audit event missing peer/server: %v", events[0])
	}
}

func readTestRendezvous(t *testing.T, conn net.Conn) *pb.RendezvousMessage {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 0, 256)
	tmp := make([]byte, 1024)
	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if data, ok := hbb.DecodeFrame(&buf); ok {
				msg := &pb.RendezvousMessage{}
				if proto.Unmarshal(data, msg) != nil {
					return nil
				}
				return msg
			}
		}
		if err != nil {
			return nil
		}
	}
}

func TestAuditDiagnosticsPolicyDeniedAndAuditFailure(t *testing.T) {
	for _, command := range []string{"info", "doctor"} {
		t.Run(command, func(t *testing.T) {
			isolateCLITest(t)
			auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
			t.Setenv("RDC_AUDIT_LOG", auditPath)
			cfg := &config.Config{Peers: map[string]config.Peer{"123": {}}}
			if err := cfg.Save(); err != nil {
				t.Fatal(err)
			}
			t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allowed_peers":["999"]}`))
			out, err := runCLI(t, command, "--json", "123")
			if err == nil {
				t.Fatal("diagnostic unexpectedly succeeded under policy denial")
			}
			var usage *UsageError
			if errors.As(err, &usage) {
				t.Fatalf("policy denial must not be a usage error: %v", err)
			}
			var de *hbb.DiagnosticError
			if !errors.As(err, &de) || de.Code != "policy_denied" || de.Stage != "resolve" {
				t.Fatalf("error = %T %v, want DiagnosticError policy_denied", err, err)
			}
			var report hbb.Diagnostics
			firstLine, _, _ := strings.Cut(out, "\n")
			if jsonErr := json.Unmarshal([]byte(firstLine), &report); jsonErr != nil {
				t.Fatalf("invalid diagnostic JSON %q: %v", out, jsonErr)
			}
			if report.Error == nil || report.Error.Code != "policy_denied" || !strings.Contains(report.Error.Message, "not allowed by policy") {
				t.Fatalf("diagnostic report = %+v", report)
			}
			events := readAuditEvents(t, auditPath)
			if len(events) != 1 || events[0]["action"] != command || events[0]["outcome"] != "denied" || events[0]["peer_id"] != "123" {
				t.Fatalf("diagnostics audit events = %v", events)
			}
		})
	}

	t.Run("audit failure before probe", func(t *testing.T) {
		isolateCLITest(t)
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		cfg := &config.Config{Server: listener.Addr().String(), Peers: map[string]config.Peer{"123": {}}}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		badPath := filepath.Join(t.TempDir(), "missing", "audit.jsonl")
		_, err = runCLI(t, "doctor", "123", "--timeout", "100ms", "--audit-log", badPath)
		if err == nil || !strings.Contains(err.Error(), "audit-log") {
			t.Fatalf("doctor error = %v, want audit-log failure", err)
		}
		assertNoTCPConnection(t, listener, 100*time.Millisecond)
	})
}

func TestAuditRedactsResolvedSecrets(t *testing.T) {
	t.Run("password file and stdin", func(t *testing.T) {
		isolateCLITest(t)
		dir := t.TempDir()
		fileSecret := "file-password-canary-1234"
		passwordFile := filepath.Join(dir, "pw.txt")
		if err := os.WriteFile(passwordFile, []byte(fileSecret+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		auditPath := filepath.Join(dir, "audit.jsonl")
		cmd := newPolicyCommand(t)
		if err := cmd.ParseFlags([]string{"--password-file", passwordFile, "--audit-log", auditPath}); err != nil {
			t.Fatal(err)
		}
		got, err := resolvePasswordFlag(cmd)
		if err != nil || got != fileSecret {
			t.Fatalf("resolvePasswordFlag file = %q, %v", got, err)
		}
		if err := writeAuditEvent(cmd, AuditEvent{Action: "secret-test", Outcome: "failure", Error: "leaked " + fileSecret}); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), fileSecret) || !strings.Contains(string(raw), "[redacted]") {
			t.Fatalf("password-file secret leaked: %s", raw)
		}

		stdinSecret := "stdin-password-canary-5678"
		auditPath2 := filepath.Join(dir, "audit2.jsonl")
		cmd2 := newPolicyCommand(t)
		cmd2.SetIn(strings.NewReader(stdinSecret + "\n"))
		if err := cmd2.ParseFlags([]string{"--password-stdin", "--audit-log", auditPath2}); err != nil {
			t.Fatal(err)
		}
		got, err = resolvePasswordFlag(cmd2)
		if err != nil || got != stdinSecret {
			t.Fatalf("resolvePasswordFlag stdin = %q, %v", got, err)
		}
		if err := writeAuditEvent(cmd2, AuditEvent{Action: "secret-test", Outcome: "failure", Error: "leaked " + stdinSecret}); err != nil {
			t.Fatal(err)
		}
		raw, err = os.ReadFile(auditPath2)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), stdinSecret) {
			t.Fatalf("password-stdin secret leaked: %s", raw)
		}
	})

	t.Run("GUI token fallback", func(t *testing.T) {
		home := isolateCLITest(t)
		guiDir := filepath.Join(home, ".config", "rustdesk")
		if runtime.GOOS == "windows" {
			guiDir = filepath.Join(home, "AppData", "Roaming", "RustDesk", "config")
		}
		if err := os.MkdirAll(guiDir, 0o700); err != nil {
			t.Fatal(err)
		}
		guiToken := "gui-token-canary-9012"
		if err := os.WriteFile(filepath.Join(guiDir, "RustDesk_local.toml"), []byte("[options]\naccess_token = '"+guiToken+"'\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		cmd := newPolicyCommand(t)
		if err := cmd.ParseFlags([]string{"--audit-log", auditPath}); err != nil {
			t.Fatal(err)
		}
		if got := getTokenFlag(cmd); got != guiToken {
			t.Fatalf("getTokenFlag = %q, want GUI token", got)
		}
		if err := writeAuditEvent(cmd, AuditEvent{Action: "secret-test", Outcome: "failure", Error: "token=" + guiToken}); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), guiToken) {
			t.Fatalf("GUI token leaked: %s", raw)
		}

		auditPath2 := filepath.Join(t.TempDir(), "audit2.jsonl")
		cmd2 := newPolicyCommand(t)
		if err := cmd2.ParseFlags([]string{"--audit-log", auditPath2}); err != nil {
			t.Fatal(err)
		}
		if err := writeAuditEvent(cmd2, AuditEvent{Action: "secret-test", Outcome: "failure", Error: "token=" + guiToken}); err != nil {
			t.Fatal(err)
		}
		raw, err = os.ReadFile(auditPath2)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), guiToken) {
			t.Fatalf("unread GUI token leaked: %s", raw)
		}
	})

	t.Run("short secret", func(t *testing.T) {
		isolateCLITest(t)
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		cmd := newPolicyCommand(t)
		if err := cmd.ParseFlags([]string{"--audit-log", auditPath}); err != nil {
			t.Fatal(err)
		}
		registerAuditSecret(cmd, "q7")
		if err := writeAuditEvent(cmd, AuditEvent{Action: "secret-test", Outcome: "failure", Error: "short q7 q7"}); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "q7") {
			t.Fatalf("short secret leaked: %s", raw)
		}
	})

	t.Run("control characters and escaped forms", func(t *testing.T) {
		isolateCLITest(t)
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		cmd := newPolicyCommand(t)
		if err := cmd.ParseFlags([]string{"--audit-log", auditPath}); err != nil {
			t.Fatal(err)
		}
		secret := "control-\ncanary\x01-token"
		registerAuditSecret(cmd, secret)
		quoted := strconv.Quote(secret)
		jsonEncoded, _ := json.Marshal(secret)
		eventError := strings.Join([]string{
			"raw=" + secret,
			"sanitized=" + sanitizeAuditText(secret),
			"quoted=" + quoted,
			"json=" + string(jsonEncoded),
		}, " | ")
		eventServer := "https://user:" + secret + "@example.com/control?token=" + secret
		if err := writeAuditEvent(cmd, AuditEvent{Action: "secret-test", Outcome: "failure", Error: eventError, Server: eventServer}); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		for _, fragment := range []string{
			"control-",
			"canary",
			"-token",
			strconv.Quote(secret)[1 : len(strconv.Quote(secret))-1],
			sanitizeAuditText(secret),
		} {
			if fragment != "" && strings.Contains(text, fragment) {
				t.Fatalf("control-character secret leaked fragment %q: %s", fragment, raw)
			}
		}
		if !strings.Contains(text, "[redacted]") {
			t.Fatalf("expected redaction marker: %s", raw)
		}
	})

	t.Run("auth set token", func(t *testing.T) {
		isolateCLITest(t)
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		t.Setenv("RDC_AUDIT_LOG", auditPath)
		token := "auth-set-control-\tcanary-3456"
		if _, err := runCLI(t, "auth", "set", token); err != nil {
			t.Fatalf("auth set: %v", err)
		}
		raw, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "canary-3456") || strings.Contains(string(raw), token) {
			t.Fatalf("auth set token leaked: %s", raw)
		}
	})
}
