package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/4nkitd/rustdesk-cli/internal/config"
)

func runShScriptLocal(t *testing.T, command string, opts shCommandOptions) (string, error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("/bin/sh required")
	}
	script := strings.TrimSuffix(shCommandScriptWithOptions(command, "testtoken", opts), "\r\n")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", script)
	cmd.Env = []string{"PATH=/bin:/usr/bin", "LC_ALL=C", "HOME=" + t.TempDir(), "TMPDIR=" + t.TempDir()}
	wire, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("script timed out: %v; output %q", ctx.Err(), wire)
	}
	if err != nil {
		t.Fatalf("run script: %v; output %q", err, wire)
	}
	var output bytes.Buffer
	completionErr := readShCompletion(bytes.NewReader(wire), &output, "testtoken")
	return output.String(), completionErr
}

func runShScriptViaStdinLocal(t *testing.T, script string) (string, error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("/bin/sh required")
	}
	script = strings.TrimSuffix(script, "\r\n") + "\n"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh")
	cmd.Stdin = strings.NewReader(script)
	cmd.Env = []string{"PATH=/bin:/usr/bin", "LC_ALL=C", "HOME=" + t.TempDir(), "TMPDIR=" + t.TempDir()}
	wire, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("script timed out: %v; output %q", ctx.Err(), wire)
	}
	if err != nil {
		t.Fatalf("run script via stdin: %v; output %q", err, wire)
	}
	var output bytes.Buffer
	completionErr := readShCompletion(bytes.NewReader(wire), &output, "testtoken")
	return output.String(), completionErr
}

func TestShOptionsCDAndEnv(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "it's a dir")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	resolvedDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	value := "it's \"quoted\" $HOME; $(false) `false` \\ back"
	const command = `printf '%s\n' "$PWD"; printf '%s' "$GREETING"; printf '%s' "$SECOND"`
	output, err := runShScriptLocal(t, command, shCommandOptions{
		HasDir: true,
		Dir:    dir,
		Env: []shEnvVar{
			{Key: "GREETING", Value: value},
			{Key: "SECOND", Value: "line1\nline2"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// pwd is logical and keeps the path spelling passed to cd; either spelling
	// of the symlinked temp parent is correct.
	wantTail := "\n" + value + "line1\nline2"
	if !strings.HasSuffix(output, wantTail) {
		t.Fatalf("output = %q, want suffix %q", output, wantTail)
	}
	reportedDir := strings.TrimSuffix(output, wantTail)
	if reportedDir != dir && reportedDir != resolvedDir {
		t.Fatalf("reported directory = %q, want %q or %q", reportedDir, dir, resolvedDir)
	}
}

func TestShOptionsCDFailureStillCompletes(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	output, err := runShScriptLocal(t, "printf should-not-run", shCommandOptions{
		HasDir: true,
		Dir:    missing,
	})
	if strings.Contains(output, "should-not-run") {
		t.Fatalf("command output %q after cd failure", output)
	}
	var exitErr *CommandExitError
	if !errors.As(err, &exitErr) || exitErr.Code == 0 {
		t.Fatalf("completion error = %v, want nonzero *CommandExitError", err)
	}
}

func TestShCDOptionLikeDirectoryIsLiteral(t *testing.T) {
	if strings.HasPrefix(shCDTarget("-P"), "-") || !strings.HasPrefix(shCDTarget("-P"), "./") {
		t.Fatalf("shCDTarget(-P) = %q, want literal relative path", shCDTarget("-P"))
	}
	if got := shCDTarget("-"); got != "./-" {
		t.Fatalf("shCDTarget(-) = %q, want ./-", got)
	}
	if got := shCDTarget("/tmp"); got != "/tmp" {
		t.Fatalf("shCDTarget(/tmp) = %q, want /tmp", got)
	}
	for _, dir := range []string{"-P", "--help", "-"} {
		output, err := runShScriptLocal(t, "printf should-not-run", shCommandOptions{
			HasDir: true,
			Dir:    dir,
		})
		if strings.Contains(output, "should-not-run") {
			t.Fatalf("--cd %q executed command output %q", dir, output)
		}
		var exitErr *CommandExitError
		if !errors.As(err, &exitErr) || exitErr.Code == 0 {
			t.Fatalf("--cd %q completion error = %v, want nonzero", dir, err)
		}
	}
}

func TestShOptionsStdin(t *testing.T) {
	input := []byte("alpha\nbeta\x00gamma ' \" $HOME\n")
	output, err := runShScriptLocal(t, "cat; printf ':done'", shCommandOptions{
		HasStdin: true,
		Stdin:    input,
	})
	if err != nil {
		t.Fatal(err)
	}
	if output != string(input)+":done" {
		t.Fatalf("output = %q, want %q", output, string(input)+":done")
	}
}

func TestShOptionsStdinPreservesRemoteExitStatus(t *testing.T) {
	output, err := runShScriptLocal(t, "cat >/dev/null; exit 47", shCommandOptions{
		HasStdin: true,
		Stdin:    []byte("ignored input"),
	})
	if output != "" {
		t.Fatalf("output = %q, want empty", output)
	}
	var exitErr *CommandExitError
	if !errors.As(err, &exitErr) || exitErr.Code != 47 {
		t.Fatalf("completion error = %v, want status 47", err)
	}
}

func TestShOptionsStdinEmptyAndLarge(t *testing.T) {
	output, err := runShScriptLocal(t, "wc -c | tr -d '[:space:]'", shCommandOptions{
		HasStdin: true,
		Stdin:    nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	if output != "0" {
		t.Fatalf("empty stdin byte count = %q, want 0", output)
	}

	input := bytes.Repeat([]byte("0123456789abcdef"), 4000)
	output, err = runShScriptLocal(t, "cat | wc -c | tr -d '[:space:]'", shCommandOptions{
		HasStdin: true,
		Stdin:    input,
	})
	if err != nil {
		t.Fatal(err)
	}
	if output != "64000" {
		t.Fatalf("large stdin byte count = %q, want 64000", output)
	}
}

func TestShStdinHeredocFormat(t *testing.T) {
	input := bytes.Repeat([]byte("payload-"), 300)
	const delimiter = "RDCLI_STDIN_rdcli-abcdef012345"
	heredoc := shBase64Heredoc(input, delimiter)
	if strings.Contains(heredoc, "payload-") {
		t.Fatalf("heredoc leaked plaintext input")
	}
	// The delimiter is random-looking and contains characters absent from
	// standard base64, so it cannot collide with the encoded payload.
	if strings.ContainsRune(delimiter, '_') == false || strings.ContainsRune(delimiter, '-') == false {
		t.Fatalf("delimiter %q lacks a base64-incompatible character", delimiter)
	}
	lines := strings.Split(heredoc, "\n")
	var body []string
	for _, line := range lines[1:] {
		if line == delimiter {
			break
		}
		body = append(body, line)
	}
	if len(body) == 0 {
		t.Fatal("heredoc body empty")
	}
	for _, line := range body {
		if len(line) > shStdinLineLength {
			t.Fatalf("base64 line length %d exceeds %d", len(line), shStdinLineLength)
		}
		if strings.Contains(line, delimiter) {
			t.Fatal("delimiter appeared in encoded body")
		}
	}
	if len(strings.Join(body, "")) != len(base64.StdEncoding.EncodeToString(input)) {
		t.Fatalf("heredoc body does not match encoded input")
	}
	script := shCommandScriptWithOptions("cat", "rdcli-abcdef012345", shCommandOptions{
		HasStdin: true,
		Stdin:    input,
	})
	for _, want := range []string{delimiter, "base64 -d", "base64 -D", "base64 --decode"} {
		if !strings.Contains(script, want) {
			t.Fatalf("script missing %q:\n%s", want, script)
		}
	}
}

func TestShOptionsQuotingDoesNotInject(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "injected")
	value := "'; touch '" + marker + "'; echo '"
	output, err := runShScriptLocal(t, `printf '%s' "$VALUE"`, shCommandOptions{
		Env: []shEnvVar{{Key: "VALUE", Value: value}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if output != value {
		t.Fatalf("output = %q, want literal %q", output, value)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("env value was interpreted by remote shell: stat err %v", err)
	}
}

func TestShOptionsValidation(t *testing.T) {
	for _, tc := range []struct {
		raw     string
		key     string
		value   string
		wantErr bool
	}{
		{raw: "KEY=VALUE", key: "KEY", value: "VALUE"},
		{raw: "EMPTY=", key: "EMPTY", value: ""},
		{raw: "WITH_EQ=a=b", key: "WITH_EQ", value: "a=b"},
		{raw: "_A1=x", key: "_A1", value: "x"},
		{raw: "NOEQUALS", wantErr: true},
		{raw: "=value", wantErr: true},
		{raw: "1BAD=x", wantErr: true},
		{raw: "BAD-KEY=x", wantErr: true},
		{raw: "BAD KEY=x", wantErr: true},
		{raw: "BAD\x00KEY=x", wantErr: true},
		{raw: "KEY=val\x00ue", wantErr: true},
	} {
		env, err := parseShEnvAssignment(tc.raw)
		if tc.wantErr {
			var usage *UsageError
			if !errors.As(err, &usage) {
				t.Errorf("parseShEnvAssignment(%q) error = %T %v, want usage error", tc.raw, err, err)
			}
			continue
		}
		if err != nil || env.Key != tc.key || env.Value != tc.value {
			t.Errorf("parseShEnvAssignment(%q) = %+v, %v; want %q=%q", tc.raw, env, err, tc.key, tc.value)
		}
	}

	cmd := newShCmd()
	if err := cmd.Flags().Parse([]string{"--cd", "some\x00dir"}); err != nil {
		t.Fatal(err)
	}
	if _, err := shOptionsFromFlags(cmd); err == nil {
		t.Fatal("NUL in --cd accepted")
	}
	if _, err := readShStdin(strings.NewReader(strings.Repeat("a", maxShStdinBytes+1))); err == nil {
		t.Fatal("stdin larger than max accepted")
	} else {
		var usage *UsageError
		if !errors.As(err, &usage) {
			t.Fatalf("oversized stdin error = %T %v, want usage error", err, err)
		}
	}
	if data, err := readShStdin(strings.NewReader(strings.Repeat("a", maxShStdinBytes))); err != nil || len(data) != maxShStdinBytes {
		t.Fatalf("max stdin read: len=%d err=%v", len(data), err)
	}
}

func TestShOneShotFlagsRejectedWithoutCommand(t *testing.T) {
	home := t.TempDir()
	for _, key := range []string{"RDC_PASSWORD", "RDC_SERVER", "RDC_KEY", "RDC_TOKEN", "RDC_CONFIG"} {
		t.Setenv(key, "")
	}
	t.Setenv("HOME", home)
	t.Setenv("RDC_CONFIG", filepath.Join(home, "config.toml"))
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"stdin", []string{"-c", "123456789", "sh", "--stdin"}},
		{"cd", []string{"-c", "123456789", "sh", "--cd", "/tmp"}},
		{"env", []string{"-c", "123456789", "sh", "--env", "A=1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := NewRootCmd()
			root.SilenceErrors = true
			root.SilenceUsage = true
			root.SetArgs(tc.args)
			err := root.Execute()
			var usage *UsageError
			if !errors.As(err, &usage) {
				t.Fatalf("error = %T %v, want usage error", err, err)
			}
			if !strings.Contains(err.Error(), "require a remote command") {
				t.Fatalf("error = %q", err)
			}
		})
	}
}

func TestShInvalidEnvRejectedBeforeDial(t *testing.T) {
	home := t.TempDir()
	for _, key := range []string{"RDC_PASSWORD", "RDC_SERVER", "RDC_KEY", "RDC_TOKEN", "RDC_CONFIG"} {
		t.Setenv(key, "")
	}
	t.Setenv("HOME", home)
	t.Setenv("RDC_CONFIG", filepath.Join(home, "config.toml"))
	for _, args := range [][]string{
		{"-c", "123456789", "sh", "--env", "NOEQUALS", "echo", "hi"},
		{"-c", "123456789", "sh", "--env", "1BAD=x", "echo", "hi"},
	} {
		root := NewRootCmd()
		root.SilenceErrors = true
		root.SilenceUsage = true
		root.SetArgs(args)
		err := root.Execute()
		var usage *UsageError
		if !errors.As(err, &usage) {
			t.Fatalf("args %q: error = %T %v, want usage error", args, err, err)
		}
	}
}

func TestShOversizedStdinRejectedBeforeDial(t *testing.T) {
	home := t.TempDir()
	for _, key := range []string{"RDC_PASSWORD", "RDC_SERVER", "RDC_KEY", "RDC_TOKEN", "RDC_CONFIG"} {
		t.Setenv(key, "")
	}
	t.Setenv("HOME", home)
	t.Setenv("RDC_CONFIG", filepath.Join(home, "config.toml"))
	root := NewRootCmd()
	root.SilenceErrors = true
	root.SilenceUsage = true
	root.SetIn(strings.NewReader(strings.Repeat("x", maxShStdinBytes+1)))
	root.SetArgs([]string{"-c", "123456789", "sh", "--stdin", "cat"})
	err := root.Execute()
	var usage *UsageError
	if !errors.As(err, &usage) || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("error = %T %v, want oversized usage error", err, err)
	}
}

func TestShPolicyDeniedPreventsDialAndAudits(t *testing.T) {
	isolateCLITest(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cfg := &config.Config{
		Server: listener.Addr().String(),
		Peers: map[string]config.Peer{
			"pipeline-peer": {Name: "peer", Password: "sh-config-secret-canary"},
		},
	}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	policyPath := writePolicyFile(t, `{"version":1,"allow_exec":false}`)
	flagSecret := "sh-flag-secret-canary"
	_, err = runCLI(t, "--policy", policyPath, "--audit-log", auditPath,
		"--password", flagSecret, "--timeout", "100ms",
		"sh", "pipeline-peer", "echo", "hi")
	if err == nil || !isPolicyError(err) || !strings.Contains(err.Error(), "exec") {
		t.Fatalf("error = %T %v, want policy denial for exec", err, err)
	}
	if tcp, ok := listener.(*net.TCPListener); ok {
		if err := tcp.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
	} else if err := listener.(interface{ SetDeadline(time.Time) error }).SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := listener.Accept(); err == nil {
		conn.Close()
		t.Fatal("sh dialed despite policy denial")
	}
	events := readAuditEvents(t, auditPath)
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want 1: %v", len(events), events)
	}
	if events[0]["action"] != "sh" || events[0]["outcome"] != "denied" || events[0]["error"] == "" {
		t.Fatalf("denied audit event = %v", events[0])
	}
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{flagSecret, "sh-config-secret-canary"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("audit log leaked secret %q: %s", secret, raw)
		}
	}
}

func runShInteractiveMock(t *testing.T, outcome, auditPath string) error {
	t.Helper()
	_, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	opts, done := shPipelineMock(t, outcome, cancel)
	cfg := &config.Config{
		Server: opts.Server,
		Key:    opts.Key,
		Peers: map[string]config.Peer{
			opts.PeerID: {Name: "pipeline", Password: "sh-config-secret-canary"},
		},
	}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	input, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	if _, err := writer.Write([]byte(shPipelineInput)); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	output, err := os.CreateTemp(t.TempDir(), "sh-output")
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	oldInput, oldOutput := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = input, output
	defer func() { os.Stdin, os.Stdout = oldInput, oldOutput }()

	_, runErr := runCLI(t, "--audit-log", auditPath,
		"--password", "sh-flag-secret-canary",
		"--relay", "--timeout", "3s",
		"sh", opts.PeerID)
	for i := 0; i < 2; i++ {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("sh mock failed: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("sh mock did not finish cleanup")
		}
	}
	return runErr
}

func TestShAuditEventsSuccessAndFailure(t *testing.T) {
	for _, outcome := range []string{"success", "peer error"} {
		t.Run(outcome, func(t *testing.T) {
			isolateCLITest(t)
			auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
			err := runShInteractiveMock(t, outcome, auditPath)
			wantOutcome := "success"
			if outcome == "success" {
				if err != nil {
					t.Fatalf("sh returned %v", err)
				}
			} else {
				wantOutcome = "failure"
				if err == nil || !strings.Contains(err.Error(), "pipeline peer failed") {
					t.Fatalf("sh error = %v, want peer failure", err)
				}
			}
			events := readAuditEvents(t, auditPath)
			if len(events) != 2 {
				t.Fatalf("audit events = %d, want 2 (started+completion): %v", len(events), events)
			}
			startedEvent := events[0]
			if startedEvent["action"] != "sh" || startedEvent["peer_id"] != "pipeline-peer" ||
				startedEvent["outcome"] != "started" {
				t.Fatalf("start audit event = %v, want action=sh peer=pipeline-peer outcome=started", startedEvent)
			}
			if server, _ := startedEvent["server"].(string); server == "" {
				t.Fatalf("start audit event missing server: %v", startedEvent)
			}
			event := events[1]
			if event["action"] != "sh" || event["peer_id"] != "pipeline-peer" || event["outcome"] != wantOutcome {
				t.Fatalf("audit event = %v, want action=sh peer=pipeline-peer outcome=%s", event, wantOutcome)
			}
			if server, _ := event["server"].(string); server == "" {
				t.Fatalf("audit event missing server: %v", event)
			}
			if server, _ := event["server"].(string); server == "" {
				t.Fatalf("audit event missing server: %v", event)
			}
			errText, _ := event["error"].(string)
			if wantOutcome == "success" && errText != "" {
				t.Fatalf("success event error = %q, want empty", errText)
			}
			if wantOutcome == "failure" && !strings.Contains(errText, "pipeline peer failed") {
				t.Fatalf("failure event error = %q", errText)
			}
			raw, err := os.ReadFile(auditPath)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"sh-flag-secret-canary", "sh-config-secret-canary"} {
				if strings.Contains(string(raw), secret) {
					t.Fatalf("audit log leaked secret %q: %s", secret, raw)
				}
			}
		})
	}
}

func TestShEnvCannotOverrideWrapperVariables(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("/bin/sh required")
	}
	input := []byte("alpha\nbeta\x00gamma ' \" $HOME\n")

	t.Run("rdcli_dec exact command cannot replace decoder", func(t *testing.T) {
		value := "/bin/sh -c id"
		output, err := runShScriptLocal(t, `cat; printf '|%s' "$rdcli_dec"`, shCommandOptions{
			HasStdin: true,
			Stdin:    input,
			Env:      []shEnvVar{{Key: "rdcli_dec", Value: value}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if want := string(input) + "|" + value; output != want {
			t.Fatalf("output = %q, want %q", output, want)
		}
	})

	t.Run("rdcli_dec injection does not run", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "injected-dec")
		value := "touch " + marker
		output, err := runShScriptLocal(t, `cat; printf '|%s' "$rdcli_dec"`, shCommandOptions{
			HasStdin: true,
			Stdin:    input,
			Env:      []shEnvVar{{Key: "rdcli_dec", Value: value}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if want := string(input) + "|" + value; output != want {
			t.Fatalf("output = %q, want %q", output, want)
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("injected command ran: stat err %v", err)
		}
	})

	t.Run("rdcli_b64 does not replace stdin payload", func(t *testing.T) {
		const value = "RVZJTA=="
		output, err := runShScriptLocal(t, `cat; printf '|%s' "$rdcli_b64"`, shCommandOptions{
			HasStdin: true,
			Stdin:    input,
			Env:      []shEnvVar{{Key: "rdcli_b64", Value: value}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if want := string(input) + "|" + value; output != want {
			t.Fatalf("output = %q, want %q", output, want)
		}
	})

	t.Run("rdcli_status does not replace completion status", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "injected-status")
		value := "7; touch " + marker
		output, err := runShScriptLocal(t, `printf '%s' "$rdcli_status"; exit 9`, shCommandOptions{
			HasStdin: true,
			Stdin:    input,
			Env:      []shEnvVar{{Key: "rdcli_status", Value: value}},
		})
		if output != value {
			t.Fatalf("output = %q, want env value %q", output, value)
		}
		var exitErr *CommandExitError
		if !errors.As(err, &exitErr) || exitErr.Code != 9 {
			t.Fatalf("completion error = %v, want status 9", err)
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("injected command ran: stat err %v", err)
		}
	})
}

func TestShStdinHeredocLineLimitAndLocalRoundTrip(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("/bin/sh required")
	}
	input := make([]byte, maxShStdinBytes)
	for i := range input {
		input[i] = byte((i*31 + i/251) & 0xff)
	}
	script := shCommandScriptWithOptions("wc -c | tr -d '[:space:]'", "testtoken", shCommandOptions{
		HasStdin: true,
		Stdin:    input,
	})
	if !strings.HasPrefix(script, "sh <<'RDCLI_SCRIPT_") {
		t.Fatalf("stdin script is not sent via outer heredoc: %.80q", script)
	}
	checkMaxLine := func(label, body string) {
		t.Helper()
		for i, line := range strings.Split(strings.TrimSuffix(body, "\r\n"), "\n") {
			if len(line) > shStdinLineLength {
				t.Fatalf("%s line %d length %d exceeds %d", label, i+1, len(line), shStdinLineLength)
			}
		}
	}
	checkMaxLine("full-stdin script", script)
	output, err := runShScriptViaStdinLocal(t, script)
	if err != nil {
		t.Fatal(err)
	}
	if output != "1048576" {
		t.Fatalf("full stdin byte count = %q, want 1048576", output)
	}

	nearScript := shCommandScriptWithOptions("cat >/dev/null; printf done; exit 23", "testtoken", shCommandOptions{
		HasStdin: true,
		Stdin:    input[:maxShStdinBytes-1],
	})
	checkMaxLine("near-limit stdin script", nearScript)
	output, err = runShScriptViaStdinLocal(t, nearScript)
	if output != "done" {
		t.Fatalf("near-limit output = %q, want done", output)
	}
	var exitErr *CommandExitError
	if !errors.As(err, &exitErr) || exitErr.Code != 23 {
		t.Fatalf("near-limit completion error = %v, want status 23", err)
	}
}

func TestShAuditStartFailurePreventsDial(t *testing.T) {
	isolateCLITest(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cfg := &config.Config{
		Server: listener.Addr().String(),
		Peers: map[string]config.Peer{
			"pipeline-peer": {Name: "peer"},
		},
	}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(t.TempDir(), "missing", "audit.jsonl")
	_, err = runCLI(t, "--audit-log", auditPath, "--timeout", "200ms",
		"sh", "pipeline-peer", "echo", "hi")
	if err == nil || !strings.Contains(err.Error(), "audit") {
		t.Fatalf("error = %T %v, want audit start failure", err, err)
	}
	if tcp, ok := listener.(*net.TCPListener); ok {
		if err := tcp.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
	} else if err := listener.(interface{ SetDeadline(time.Time) error }).SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := listener.Accept(); err == nil {
		conn.Close()
		t.Fatal("sh dialed despite start audit failure")
	}
}
