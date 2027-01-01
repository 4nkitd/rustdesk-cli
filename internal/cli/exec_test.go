package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/4nkitd/rustdesk-cli/internal/config"

	"github.com/spf13/cobra"
)

func setupExecTestEnv(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	for _, key := range []string{"RDC_PASSWORD", "RDC_SERVER", "RDC_KEY", "RDC_TOKEN", "RDC_CONFIG", "RDC_OTP", "RDC_POLICY", "RDC_AUDIT_LOG"} {
		t.Setenv(key, "")
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	t.Setenv("RDC_CONFIG", filepath.Join(home, "rdcli.toml"))
	return filepath.Join(home, "rdcli.toml")
}

func saveExecTestConfig(t *testing.T, cfg *config.Config) {
	t.Helper()
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
}

func newExecTestCmd(t *testing.T, argv ...string) (*cobra.Command, []string, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	cmd := newExecCmd()
	registerCommonFlags(cmd)
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetContext(context.Background())
	if err := cmd.ParseFlags(argv); err != nil {
		t.Fatalf("parse flags %q: %v", argv, err)
	}
	return cmd, cmd.Flags().Args(), &out, &errOut
}

func TestExecFlagDefaultsAndRegistration(t *testing.T) {
	cmd := newExecCmd()
	for name, want := range map[string]string{
		"parallel":        "4",
		"command-timeout": "5m0s",
	} {
		flag := cmd.Flags().Lookup(name)
		if flag == nil || flag.DefValue != want {
			t.Errorf("--%s default = %v, want %s", name, flag, want)
		}
	}
	root := NewRootCmd()
	found, _, err := root.Find([]string{"exec"})
	if err != nil || found.Name() != "exec" {
		t.Fatalf("exec not registered: found=%v err=%v", found, err)
	}
}

func TestSelectExecPeersUnionDedupSort(t *testing.T) {
	setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{
		Peers: map[string]config.Peer{
			"1001": {Name: "prod-a", Password: "pw1"},
			"2002": {Name: "prod-b", Password: "pw2"},
			"3003": {Name: "other", Password: "pw3"},
		},
		Tags: map[string][]string{
			"1001": {"Prod"},
			"2002": {"prod"},
			"3003": {"staging"},
			"4004": {"PROD"},
		},
	})
	cmd, _, _, _ := newExecTestCmd(t, "--json")
	peers, err := selectExecPeersWith(cmd, []string{"3003", "prod-a", "3003"}, []string{"prod"}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	gotIDs := make([]string, 0, len(peers))
	gotPass := make(map[string]string)
	for _, peer := range peers {
		gotIDs = append(gotIDs, peer.ID)
		gotPass[peer.ID] = peer.Password
	}
	wantIDs := []string{"1001", "2002", "3003", "4004"}
	if strings.Join(gotIDs, ",") != strings.Join(wantIDs, ",") {
		t.Fatalf("selected IDs = %v, want %v", gotIDs, wantIDs)
	}
	if gotPass["1001"] != "pw1" || gotPass["2002"] != "pw2" || gotPass["3003"] != "pw3" || gotPass["4004"] != "" {
		t.Fatalf("passwords = %+v", gotPass)
	}
}

func TestSelectExecPeersOnlineFiltersTagDiscoveredOnly(t *testing.T) {
	setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{
		Peers: map[string]config.Peer{
			"1001": {Name: "prod-a"},
			"3003": {Name: "other"},
		},
		Tags: map[string][]string{
			"1001": {"prod"},
			"2002": {"prod"},
			"4004": {"prod"},
			"3003": {"staging"},
		},
	})
	cmd, _, _, _ := newExecTestCmd(t, "--json", "--online")
	var checked []string
	var checkedServer string
	checker := func(server string, ids []string, _ time.Duration) (map[string]bool, error) {
		checkedServer = server
		checked = append(checked, ids...)
		return map[string]bool{"1001": true, "2002": false, "4004": true}, nil
	}
	peers, err := selectExecPeersWith(cmd, []string{"3003"}, []string{"prod"}, true, checker)
	if err != nil {
		t.Fatal(err)
	}
	if checkedServer == "" {
		t.Fatal("online check did not receive server")
	}
	if strings.Join(checked, ",") != "1001,2002,4004" {
		t.Fatalf("online check IDs = %v, want only tag-discovered IDs", checked)
	}
	got := make([]string, 0, len(peers))
	for _, peer := range peers {
		got = append(got, peer.ID)
	}
	if strings.Join(got, ",") != "1001,3003,4004" {
		t.Fatalf("selected IDs = %v, want explicit target retained and offline tag peer removed", got)
	}
}

func TestSelectExecPeersValidation(t *testing.T) {
	setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{
		Peers: map[string]config.Peer{"1001": {Name: "prod-a"}},
		Tags:  map[string][]string{"1001": {"prod"}},
	})
	for _, tc := range []struct {
		name    string
		targets []string
		tags    []string
		online  bool
		want    string
	}{
		{name: "no_selector", want: "at least one --target or --tag"},
		{name: "unknown_target", targets: []string{"no-such-machine-reference"}, want: "unknown machine reference"},
		{name: "empty_target", targets: []string{""}, want: "machine reference must not be empty"},
		{name: "empty_tag", tags: []string{" "}, want: "tag must not be empty"},
		{name: "unmatched_tag", tags: []string{"missing"}, want: "no machines matched"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd, _, _, _ := newExecTestCmd(t, "--json")
			_, err := selectExecPeersWith(cmd, tc.targets, tc.tags, tc.online, func(string, []string, time.Duration) (map[string]bool, error) {
				t.Fatal("online checker must not be called")
				return nil, nil
			})
			var usage *UsageError
			if !errors.As(err, &usage) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %T %v, want usage containing %q", err, err, tc.want)
			}
		})
	}
}

func TestValidateExecPeerID(t *testing.T) {
	for _, valid := range []string{"123456789", "kali-box", "192.0.2.10", "[2001:db8::1]:21118"} {
		if err := validateExecPeerID(valid); err != nil {
			t.Errorf("validateExecPeerID(%q) = %v", valid, err)
		}
	}
	for _, invalid := range []string{"", "a b", "a\tb", "a\nb", "a\x00b", strings.Repeat("1", maxExecPeerIDLength+1)} {
		err := validateExecPeerID(invalid)
		var usage *UsageError
		if !errors.As(err, &usage) {
			t.Errorf("validateExecPeerID(%q) = %T %v, want usage error", invalid, err, err)
		}
	}
}

func TestExecPoolDeterministicJSONAndRemoteExitCodes(t *testing.T) {
	setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{
		Peers: map[string]config.Peer{
			"1001": {Name: "one", Password: "pw1"},
			"2002": {Name: "two", Password: "pw2"},
			"3003": {Name: "three", Password: "pw3"},
		},
	})
	cmd, args, out, errOut := newExecTestCmd(t, "--json", "--parallel", "2",
		"--target", "3003", "--target", "1001", "--target", "2002",
		"--", "echo", "hello world", "--raw")
	var active, maxActive, calls atomic.Int32
	var mu sync.Mutex
	var commands []string
	var passwords = map[string]string{}
	executor := func(parent context.Context, _ execDialBase, host execPeer, password, command string, commandTimeout time.Duration) execHostResult {
		calls.Add(1)
		n := active.Add(1)
		for {
			prev := maxActive.Load()
			if n <= prev || maxActive.CompareAndSwap(prev, n) {
				break
			}
		}
		defer active.Add(-1)
		mu.Lock()
		commands = append(commands, command)
		passwords[host.ID] = password
		mu.Unlock()
		if commandTimeout != oneShotCommandTimeout {
			return execHostResult{ID: host.ID, Error: "wrong timeout", ExitCode: intPtr(1)}
		}
		switch host.ID {
		case "1001":
			time.Sleep(30 * time.Millisecond)
			return execHostResult{ID: host.ID, Success: false, ExitCode: intPtr(7), Output: "out-1001\n", Error: "remote command exited with status 7", DurationMs: 30}
		case "2002":
			time.Sleep(10 * time.Millisecond)
			return execHostResult{ID: host.ID, Success: true, ExitCode: intPtr(0), Output: "out-2002", DurationMs: 10}
		default:
			return execHostResult{ID: host.ID, Success: true, ExitCode: intPtr(0), Output: "out-3003\n", DurationMs: 1}
		}
	}
	err := runExecWith(cmd, args, executor)
	var silent *SilentExitError
	if !errors.As(err, &silent) || silent.Code != 1 {
		t.Fatalf("aggregate error = %T %v, want SilentExitError{1}", err, err)
	}
	if calls.Load() != 3 {
		t.Fatalf("executor calls = %d, want 3", calls.Load())
	}
	if maxActive.Load() < 2 || maxActive.Load() > 2 {
		t.Fatalf("max concurrency = %d, want 2", maxActive.Load())
	}
	if len(commands) != 3 || commands[0] != "echo hello world --raw" {
		t.Fatalf("commands = %v, want joined command string", commands)
	}
	if passwords["1001"] != "pw1" || passwords["2002"] != "pw2" || passwords["3003"] != "pw3" {
		t.Fatalf("passwords = %v", passwords)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("stdout must be one JSON object on one line, got %q", out.String())
	}
	var summary execSummaryJSON
	if err := json.Unmarshal(out.Bytes(), &summary); err != nil {
		t.Fatalf("decode JSON %q: %v", out.String(), err)
	}
	if summary.Version != 1 || summary.Success {
		t.Fatalf("summary = %+v", summary)
	}
	if len(summary.Results) != 3 {
		t.Fatalf("results len = %d, want 3", len(summary.Results))
	}
	wantIDs := []string{"1001", "2002", "3003"}
	for i, id := range wantIDs {
		if summary.Results[i].ID != id {
			t.Fatalf("results order = %+v", summary.Results)
		}
	}
	if r := summary.Results[0]; r.Success || r.ExitCode == nil || *r.ExitCode != 7 || r.Output != "out-1001\n" || r.Error == "" {
		t.Fatalf("result 1001 = %+v", r)
	}
	if r := summary.Results[1]; !r.Success || r.ExitCode == nil || *r.ExitCode != 0 || r.Output != "out-2002" {
		t.Fatalf("result 2002 = %+v", r)
	}
	if r := summary.Results[2]; !r.Success || r.ExitCode == nil || *r.ExitCode != 0 || r.Output != "out-3003\n" {
		t.Fatalf("result 3003 = %+v", r)
	}
	if errOut.Len() != 0 {
		t.Fatalf("JSON mode stderr = %q, want empty", errOut.String())
	}
}

func TestExecHumanOutputOrderAndStderr(t *testing.T) {
	setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{
		Peers: map[string]config.Peer{
			"1001": {Name: "one"},
			"2002": {Name: "two"},
		},
	})
	cmd, args, out, errOut := newExecTestCmd(t, "--parallel", "2", "--target", "2002", "--target", "1001", "--", "uname")
	executor := func(_ context.Context, _ execDialBase, host execPeer, _, _ string, _ time.Duration) execHostResult {
		switch host.ID {
		case "1001":
			return execHostResult{ID: host.ID, Success: false, ExitCode: intPtr(3), Output: "partial-1001", Error: "remote command exited with status 3"}
		default:
			return execHostResult{ID: host.ID, Success: true, ExitCode: intPtr(0), Output: "linux-2002\n"}
		}
	}
	err := runExecWith(cmd, args, executor)
	var silent *SilentExitError
	if !errors.As(err, &silent) || silent.Code != 1 {
		t.Fatalf("error = %T %v, want silent exit 1", err, err)
	}
	text := out.String()
	i1001 := strings.Index(text, "==> 1001 <==")
	i2002 := strings.Index(text, "==> 2002 <==")
	if i1001 < 0 || i2002 < 0 || i1001 > i2002 {
		t.Fatalf("headers missing or not sorted:\n%s", text)
	}
	if !strings.Contains(text, "partial-1001\n") || !strings.Contains(text, "linux-2002\n") {
		t.Fatalf("human output missing host output:\n%q", text)
	}
	if !strings.Contains(errOut.String(), "1001: ") || strings.Contains(errOut.String(), "2002:") {
		t.Fatalf("stderr = %q, want only failed host error", errOut.String())
	}
}

func TestExecAllSuccessAndPasswordOverride(t *testing.T) {
	setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{
		Peers: map[string]config.Peer{
			"1001": {Name: "one", Password: "config-pw"},
			"2002": {Name: "two", Password: "config-pw2"},
		},
	})
	cmd, args, out, errOut := newExecTestCmd(t, "--json", "--password", "shared-pw",
		"--target", "1001", "--target", "2002", "--", "true")
	gotPasswords := map[string]string{}
	var mu sync.Mutex
	executor := func(_ context.Context, _ execDialBase, host execPeer, password, _ string, _ time.Duration) execHostResult {
		mu.Lock()
		gotPasswords[host.ID] = password
		mu.Unlock()
		return execHostResult{ID: host.ID, Success: true, Output: "ok"}
	}
	if err := runExecWith(cmd, args, executor); err != nil {
		t.Fatalf("all-success run returned %v", err)
	}
	if gotPasswords["1001"] != "shared-pw" || gotPasswords["2002"] != "shared-pw" {
		t.Fatalf("override passwords = %v", gotPasswords)
	}
	var summary execSummaryJSON
	if err := json.Unmarshal(out.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if !summary.Success || len(summary.Results) != 2 {
		t.Fatalf("summary = %+v", summary)
	}
	if errOut.Len() != 0 {
		t.Fatalf("stderr = %q", errOut.String())
	}
}

func TestExecUsageErrorsDoNotRun(t *testing.T) {
	setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{"1001": {Name: "one"}}})
	for _, tc := range []struct {
		name string
		argv []string
		want string
	}{
		{"no_selector", []string{"--", "echo", "hi"}, "at least one --target or --tag"},
		{"parallel_low", []string{"--target", "1001", "--parallel", "0", "--", "true"}, "--parallel"},
		{"parallel_high", []string{"--target", "1001", "--parallel", "33", "--", "true"}, "--parallel"},
		{"timeout_zero", []string{"--target", "1001", "--command-timeout", "0s", "--", "true"}, "--command-timeout"},
		{"timeout_negative", []string{"--target", "1001", "--command-timeout", "-1s", "--", "true"}, "--command-timeout"},
		{"nul_command", []string{"--target", "1001", "--", "echo", "a\x00b"}, "NUL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd, args, out, _ := newExecTestCmd(t, tc.argv...)
			called := false
			executor := func(context.Context, execDialBase, execPeer, string, string, time.Duration) execHostResult {
				called = true
				return execHostResult{}
			}
			err := runExecWith(cmd, args, executor)
			var usage *UsageError
			if !errors.As(err, &usage) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %T %v, want usage containing %q", err, err, tc.want)
			}
			if called {
				t.Fatal("executor ran for usage error")
			}
			if out.Len() != 0 {
				t.Fatalf("non-JSON usage error wrote stdout %q", out.String())
			}
		})
	}
}

func TestExecNoArgsUsageError(t *testing.T) {
	setupExecTestEnv(t)
	cmd, args, _, _ := newExecTestCmd(t)
	err := runExecWith(cmd, args, func(context.Context, execDialBase, execPeer, string, string, time.Duration) execHostResult {
		t.Fatal("executor must not run")
		return execHostResult{}
	})
	var usage *UsageError
	if !errors.As(err, &usage) || !strings.Contains(err.Error(), "usage: rdcli exec") {
		t.Fatalf("error = %T %v", err, err)
	}
}

func TestExecHostCanceledParentFailsWithoutDialing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	result := runExecHost(ctx, execDialBase{Timeout: time.Second}, execPeer{ID: "123456789"}, "", "true", time.Second)
	if result.Success || result.ExitCode != nil || result.Error == "" {
		t.Fatalf("result = %+v, want failure with nil exit_code", result)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("canceled host took %s", elapsed)
	}
	if !strings.Contains(result.Error, "context canceled") {
		t.Fatalf("error = %q, want context canceled", result.Error)
	}
}

func TestExecJSONUsageErrorEmitsErrorObject(t *testing.T) {
	setupExecTestEnv(t)
	cmd, args, out, _ := newExecTestCmd(t, "--json", "--target", "1001", "--parallel", "0", "--", "true")
	err := runExecWith(cmd, args, func(context.Context, execDialBase, execPeer, string, string, time.Duration) execHostResult {
		t.Fatal("executor must not run")
		return execHostResult{}
	})
	var usage *UsageError
	if !errors.As(err, &usage) {
		t.Fatalf("error = %T %v, want usage", err, err)
	}
	var errJSON errorJSON
	if err := json.Unmarshal(out.Bytes(), &errJSON); err != nil {
		t.Fatalf("stdout %q: %v", out.String(), err)
	}
	if errJSON.Version != 1 || errJSON.Success || !strings.Contains(errJSON.Error, "--parallel") {
		t.Fatalf("error JSON = %+v", errJSON)
	}
}

func TestExecInvalidTagDeviceIDRejected(t *testing.T) {
	setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{
		Tags: map[string][]string{"bad id": {"prod"}},
	})
	cmd, _, _, _ := newExecTestCmd(t, "--json")
	_, err := selectExecPeersWith(cmd, nil, []string{"prod"}, false, nil)
	var usage *UsageError
	if !errors.As(err, &usage) || !strings.Contains(err.Error(), "whitespace") {
		t.Fatalf("error = %T %v, want usage peer ID error", err, err)
	}
}

func TestExecOutputWithoutTrailingNewlineGetsSeparator(t *testing.T) {
	setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{"1001": {}}})
	cmd, args, out, _ := newExecTestCmd(t, "--target", "1001", "--", "true")
	err := runExecWith(cmd, args, func(context.Context, execDialBase, execPeer, string, string, time.Duration) execHostResult {
		return execHostResult{ID: "1001", Success: true, Output: "no-newline"}
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := out.String(), "==> 1001 <==\nno-newline\n"; got != want {
		t.Fatalf("human output = %q, want %q", got, want)
	}
}

func TestExecConfigBrokenIsRuntimeError(t *testing.T) {
	configPath := setupExecTestEnv(t)
	if err := os.Mkdir(configPath, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd, args, out, _ := newExecTestCmd(t, "--json", "--target", "1001", "--", "true")
	err := runExecWith(cmd, args, func(context.Context, execDialBase, execPeer, string, string, time.Duration) execHostResult {
		t.Fatal("executor must not run")
		return execHostResult{}
	})
	if err == nil || errors.As(err, new(*UsageError)) || !strings.Contains(err.Error(), "config") {
		t.Fatalf("error = %T %v, want runtime config error", err, err)
	}
	var errJSON errorJSON
	if err := json.Unmarshal(out.Bytes(), &errJSON); err != nil || errJSON.Success {
		t.Fatalf("error JSON = %+v err=%v", errJSON, err)
	}
}

func TestExecPolicyOperationDeniedAndInsecure(t *testing.T) {
	setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{
		Peers: map[string]config.Peer{"1001": {Name: "one"}},
	})

	t.Run("exec denied", func(t *testing.T) {
		policyPath := writePolicyFile(t, `{"version":1,"allow_exec":false}`)
		cmd, args, _, _ := newExecTestCmd(t, "--policy", policyPath, "--target", "1001", "--", "true")
		err := runExecWith(cmd, args, func(context.Context, execDialBase, execPeer, string, string, time.Duration) execHostResult {
			t.Fatal("executor must not run when exec is denied")
			return execHostResult{}
		})
		if err == nil || !isPolicyError(err) || !strings.Contains(err.Error(), "exec") {
			t.Fatalf("error = %T %v, want policy denial for exec", err, err)
		}
	})

	t.Run("insecure denied", func(t *testing.T) {
		policyPath := writePolicyFile(t, `{"version":1,"allow_exec":true}`)
		cmd, args, _, _ := newExecTestCmd(t, "--policy", policyPath, "--yes", "--target", "1001", "--", "true")
		err := runExecWith(cmd, args, func(context.Context, execDialBase, execPeer, string, string, time.Duration) execHostResult {
			t.Fatal("executor must not run when --yes is denied")
			return execHostResult{}
		})
		if err == nil || !isPolicyError(err) || !strings.Contains(err.Error(), "insecure") {
			t.Fatalf("error = %T %v, want policy denial for insecure", err, err)
		}
	})

	t.Run("insecure allowed", func(t *testing.T) {
		policyPath := writePolicyFile(t, `{"version":1,"allow_exec":true,"allow_insecure":true}`)
		cmd, args, _, _ := newExecTestCmd(t, "--policy", policyPath, "--yes", "--target", "1001", "--", "true")
		calls := 0
		err := runExecWith(cmd, args, func(_ context.Context, _ execDialBase, host execPeer, _, _ string, _ time.Duration) execHostResult {
			calls++
			return execHostResult{ID: host.ID, Success: true, Output: "ok"}
		})
		if err != nil {
			t.Fatalf("allowed run returned %v", err)
		}
		if calls != 1 {
			t.Fatalf("executor calls = %d, want 1", calls)
		}
	})
}

func TestExecPolicyTargetsRejectWholeManifest(t *testing.T) {
	setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{
		Server: "blocked.example:21116",
		Peers: map[string]config.Peer{
			"1001": {Name: "one"},
			"1002": {Name: "two"},
		},
		Tags: map[string][]string{
			"1001": {"prod"},
			"1002": {"prod"},
		},
	})

	t.Run("peer denied rejects batch", func(t *testing.T) {
		policyPath := writePolicyFile(t, `{"version":1,"allow_exec":true,"allowed_peers":["1001"]}`)
		cmd, args, _, _ := newExecTestCmd(t, "--policy", policyPath,
			"--target", "1001", "--target", "1002", "--", "true")
		err := runExecWith(cmd, args, func(context.Context, execDialBase, execPeer, string, string, time.Duration) execHostResult {
			t.Fatal("no host may execute when any manifest peer is denied")
			return execHostResult{}
		})
		if err == nil || !isPolicyError(err) || !strings.Contains(err.Error(), "1002") {
			t.Fatalf("error = %T %v, want policy denial for peer 1002", err, err)
		}
	})

	t.Run("server denied rejects batch", func(t *testing.T) {
		policyPath := writePolicyFile(t, `{"version":1,"allow_exec":true,"allowed_servers":["good.example:21116"]}`)
		cmd, args, _, _ := newExecTestCmd(t, "--policy", policyPath,
			"--target", "1001", "--target", "1002", "--", "true")
		err := runExecWith(cmd, args, func(context.Context, execDialBase, execPeer, string, string, time.Duration) execHostResult {
			t.Fatal("no host may execute when the server is denied")
			return execHostResult{}
		})
		if err == nil || !isPolicyError(err) || !strings.Contains(err.Error(), "server") {
			t.Fatalf("error = %T %v, want policy server denial", err, err)
		}
	})

	t.Run("target denied before online check", func(t *testing.T) {
		policyPath := writePolicyFile(t, `{"version":1,"allow_exec":true,"allowed_peers":["1001"]}`)
		cmd, _, _, _ := newExecTestCmd(t, "--policy", policyPath, "--online")
		_, err := selectExecPeersWith(cmd, nil, []string{"prod"}, true, func(string, []string, time.Duration) (map[string]bool, error) {
			t.Fatal("online check must not run before policy target validation")
			return nil, nil
		})
		if err == nil || !isPolicyError(err) {
			t.Fatalf("error = %T %v, want policy target denial", err, err)
		}
	})

	t.Run("target allowed works", func(t *testing.T) {
		policyPath := writePolicyFile(t, `{"version":1,"allow_exec":true,"allowed_servers":["blocked.example:21116"],"allowed_peers":["1001"]}`)
		cmd, args, _, _ := newExecTestCmd(t, "--policy", policyPath,
			"--target", "1001", "--", "true")
		calls := 0
		err := runExecWith(cmd, args, func(_ context.Context, _ execDialBase, host execPeer, _, _ string, _ time.Duration) execHostResult {
			calls++
			return execHostResult{ID: host.ID, Success: true, Output: "ok"}
		})
		if err != nil {
			t.Fatalf("allowed run returned %v", err)
		}
		if calls != 1 {
			t.Fatalf("executor calls = %d, want 1", calls)
		}
	})
}

func TestExecAuditWritesPerHostEventsAndRedactsSecrets(t *testing.T) {
	setupExecTestEnv(t)
	configPassword := "exec-config-password-canary"
	saveExecTestConfig(t, &config.Config{
		Peers: map[string]config.Peer{
			"1001": {Name: "one", Password: configPassword},
			"2002": {Name: "two", Password: configPassword},
		},
	})
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	flagPassword := "exec-flag-password-canary"
	tokenCanary := "exec-token-canary"
	cmd, args, _, _ := newExecTestCmd(t, "--json", "--audit-log", auditPath,
		"--password", flagPassword, "--token", tokenCanary,
		"--target", "1001", "--target", "2002", "--", "true")
	executor := func(_ context.Context, _ execDialBase, host execPeer, _, _ string, _ time.Duration) execHostResult {
		if host.ID == "1001" {
			return execHostResult{
				ID:         host.ID,
				Success:    false,
				ExitCode:   intPtr(7),
				Error:      "auth failed password=" + flagPassword + " token=" + tokenCanary + " config=" + configPassword,
				DurationMs: 17,
			}
		}
		return execHostResult{ID: host.ID, Success: true, ExitCode: intPtr(0), DurationMs: 9}
	}
	err := runExecWith(cmd, args, executor)
	var silent *SilentExitError
	if !errors.As(err, &silent) || silent.Code != 1 {
		t.Fatalf("aggregate error = %T %v, want SilentExitError{1}", err, err)
	}
	events := readAuditEvents(t, auditPath)
	if len(events) != 5 {
		t.Fatalf("audit events = %d, want 5 (selection+start+completion per host): %v", len(events), events)
	}
	type peerEvents struct {
		started    map[string]any
		completion map[string]any
	}
	byPeer := map[string]*peerEvents{}
	selectionStarted := 0
	for _, event := range events {
		if event["action"] != "exec" {
			t.Errorf("action = %v, want exec", event["action"])
		}
		if server, _ := event["server"].(string); server == "" {
			t.Errorf("server missing in %v", event)
		}
		id, _ := event["peer_id"].(string)
		if id == "" {
			if event["outcome"] != "started" {
				t.Errorf("unexpected peerless event %v", event)
			}
			selectionStarted++
			continue
		}
		if byPeer[id] == nil {
			byPeer[id] = &peerEvents{}
		}
		switch event["outcome"] {
		case "started":
			if byPeer[id].started != nil {
				t.Errorf("duplicate started event for %s: %v", id, event)
			}
			byPeer[id].started = event
		case "failure", "success":
			if byPeer[id].completion != nil {
				t.Errorf("duplicate completion event for %s: %v", id, event)
			}
			byPeer[id].completion = event
		default:
			t.Errorf("unexpected outcome in %v", event)
		}
	}
	if selectionStarted != 1 {
		t.Fatalf("selection started events = %d, want 1", selectionStarted)
	}
	for _, id := range []string{"1001", "2002"} {
		if byPeer[id] == nil || byPeer[id].started == nil || byPeer[id].completion == nil {
			t.Fatalf("peer %s events = %+v, want started and completion", id, byPeer[id])
		}
		if _, ok := byPeer[id].started["exit_code"]; ok {
			t.Fatalf("started event has exit_code: %v", byPeer[id].started)
		}
	}
	failure := byPeer["1001"].completion
	if failure["outcome"] != "failure" || failure["exit_code"] != float64(7) || failure["duration_ms"] != float64(17) {
		t.Fatalf("failure event = %v", failure)
	}
	if errText, _ := failure["error"].(string); errText == "" || !strings.Contains(errText, "[redacted]") {
		t.Fatalf("failure error = %q, want redacted non-empty error", errText)
	}
	success := byPeer["2002"].completion
	if success["outcome"] != "success" || success["exit_code"] != float64(0) || success["duration_ms"] != float64(9) {
		t.Fatalf("success event = %v", success)
	}
	if errText, _ := success["error"].(string); errText != "" {
		t.Fatalf("success error = %q, want empty", errText)
	}
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{flagPassword, tokenCanary, configPassword} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("audit log leaked secret %q: %s", secret, raw)
		}
	}
}

func TestExecAuditWriteFailureReturned(t *testing.T) {
	setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{"1001": {Name: "one"}}})
	badPath := filepath.Join(t.TempDir(), "missing", "audit.jsonl")
	cmd, args, _, _ := newExecTestCmd(t, "--audit-log", badPath, "--target", "1001", "--", "true")
	calls := 0
	err := runExecWith(cmd, args, func(_ context.Context, _ execDialBase, host execPeer, _, _ string, _ time.Duration) execHostResult {
		calls++
		return execHostResult{ID: host.ID, Success: true, ExitCode: intPtr(0), Output: "ok"}
	})
	if err == nil || !strings.Contains(err.Error(), "exec: audit:") {
		t.Fatalf("error = %T %v, want exec: audit error", err, err)
	}
	if calls != 0 {
		t.Fatalf("executor calls = %d, want 0 when start audit fails", calls)
	}
}

func TestExecPolicyDeniedWritesSingleAuditEvent(t *testing.T) {
	setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{
		Peers: map[string]config.Peer{"1001": {Name: "one"}, "1002": {Name: "two"}},
	})

	t.Run("operation denied", func(t *testing.T) {
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		policyPath := writePolicyFile(t, `{"version":1,"allow_exec":false}`)
		cmd, args, _, _ := newExecTestCmd(t, "--audit-log", auditPath, "--policy", policyPath,
			"--target", "1001", "--", "true")
		err := runExecWith(cmd, args, func(context.Context, execDialBase, execPeer, string, string, time.Duration) execHostResult {
			t.Fatal("executor must not run")
			return execHostResult{}
		})
		if err == nil || !isPolicyError(err) {
			t.Fatalf("error = %T %v, want policy denial", err, err)
		}
		events := readAuditEvents(t, auditPath)
		if len(events) != 1 {
			t.Fatalf("audit events = %d, want 1: %v", len(events), events)
		}
		if events[0]["action"] != "exec" || events[0]["outcome"] != "denied" || events[0]["error"] == "" {
			t.Fatalf("denied event = %v", events[0])
		}
	})

	t.Run("target denied", func(t *testing.T) {
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		policyPath := writePolicyFile(t, `{"version":1,"allow_exec":true,"allowed_peers":["1001"]}`)
		cmd, args, _, _ := newExecTestCmd(t, "--audit-log", auditPath, "--policy", policyPath,
			"--target", "1001", "--target", "1002", "--", "true")
		err := runExecWith(cmd, args, func(context.Context, execDialBase, execPeer, string, string, time.Duration) execHostResult {
			t.Fatal("executor must not run")
			return execHostResult{}
		})
		if err == nil || !isPolicyError(err) {
			t.Fatalf("error = %T %v, want policy denial", err, err)
		}
		events := readAuditEvents(t, auditPath)
		if len(events) != 2 {
			t.Fatalf("audit events = %d, want 2 (selection start+denied): %v", len(events), events)
		}
		if events[0]["action"] != "exec" || events[0]["outcome"] != "started" || events[0]["peer_id"] != nil {
			t.Fatalf("selection start event = %v", events[0])
		}
		if events[1]["action"] != "exec" || events[1]["outcome"] != "denied" || events[1]["peer_id"] != "1002" {
			t.Fatalf("denied event = %v", events[1])
		}
	})
}

func TestBoundedOutputWriterCapsAndReportsLimit(t *testing.T) {
	writer := &boundedOutputWriter{limit: 1024}
	if n, err := writer.Write(bytes.Repeat([]byte("a"), 1024)); err != nil || n != 1024 {
		t.Fatalf("write at limit: n=%d err=%v", n, err)
	}
	if n, err := writer.Write([]byte("b")); n != 0 || err == nil || !strings.Contains(err.Error(), "output exceeded 1024 bytes") {
		t.Fatalf("write past limit: n=%d err=%v, want output exceeded error", n, err)
	}
	if got := writer.String(); len(got) != 1024 {
		t.Fatalf("buffered length = %d, want 1024", len(got))
	}

	crossing := &boundedOutputWriter{limit: 8}
	if n, err := crossing.Write([]byte("12345")); n != 5 || err != nil {
		t.Fatalf("prefix write: n=%d err=%v", n, err)
	}
	if n, err := crossing.Write([]byte("67890")); n != 3 || err == nil || !strings.Contains(err.Error(), "output exceeded 8 bytes") {
		t.Fatalf("crossing write: n=%d err=%v, want partial write then limit error", n, err)
	}
	if crossing.String() != "12345678" {
		t.Fatalf("crossing output = %q, want 12345678", crossing.String())
	}
}

func readAuditEventsLocked(t *testing.T, path string) []map[string]any {
	t.Helper()
	auditWriteMu.Lock()
	defer auditWriteMu.Unlock()
	return readAuditEvents(t, path)
}

func TestExecOversizedOutputStopsCompletionAndSiblingCompletesAudit(t *testing.T) {
	output := &boundedOutputWriter{limit: maxExecOutputBytes}
	wire := "\x1eout-token:start\x1f" + strings.Repeat("x", maxExecOutputBytes+4096) + "\x1eout-token:exit:0\x1f"
	limitErr := readShCompletion(strings.NewReader(wire), output, "out-token")
	if limitErr == nil || !strings.Contains(limitErr.Error(), "output exceeded 1048576 bytes") {
		t.Fatalf("completion error = %v, want output limit error", limitErr)
	}
	if len(output.String()) != maxExecOutputBytes {
		t.Fatalf("bounded output length = %d, want %d", len(output.String()), maxExecOutputBytes)
	}

	setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{
		Peers: map[string]config.Peer{
			"1001": {Name: "one"},
			"2002": {Name: "two"},
			"3003": {Name: "three"},
		},
	})
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	cmd, args, out, _ := newExecTestCmd(t, "--json", "--audit-log", auditPath,
		"--parallel", "3", "--target", "1001", "--target", "2002", "--target", "3003", "--", "yes")
	entered := make(chan string, 3)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseHost := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseHost()
	executor := func(_ context.Context, _ execDialBase, host execPeer, _, _ string, _ time.Duration) execHostResult {
		entered <- host.ID
		if host.ID == "3003" {
			<-release
		}
		if host.ID == "1001" {
			return execHostResult{
				ID:         host.ID,
				Success:    false,
				Output:     output.String(),
				Error:      limitErr.Error(),
				DurationMs: 3,
			}
		}
		return execHostResult{ID: host.ID, Success: true, ExitCode: intPtr(0), Output: "ok", DurationMs: 5}
	}
	resultCh := make(chan error, 1)
	go func() {
		resultCh <- runExecWith(cmd, args, executor)
	}()
	for i := 0; i < 3; i++ {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("executors did not start")
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		events := readAuditEventsLocked(t, auditPath)
		var failed1001, success2002, started3003, completed3003 bool
		for _, event := range events {
			id, _ := event["peer_id"].(string)
			outcome, _ := event["outcome"].(string)
			switch {
			case id == "1001" && outcome == "failure":
				failed1001 = true
			case id == "2002" && outcome == "success":
				success2002 = true
			case id == "3003" && outcome == "started":
				started3003 = true
			case id == "3003" && (outcome == "success" || outcome == "failure"):
				completed3003 = true
			}
		}
		if failed1001 && success2002 && started3003 {
			if completed3003 {
				t.Fatal("stalled host completion appeared before release")
			}
			break
		}
		if time.Now().After(deadline) {
			releaseHost()
			t.Fatalf("completed hosts not audited while sibling stalled: %v", events)
		}
		time.Sleep(10 * time.Millisecond)
	}
	releaseHost()
	select {
	case err := <-resultCh:
		var silent *SilentExitError
		if !errors.As(err, &silent) || silent.Code != 1 {
			t.Fatalf("aggregate error = %T %v, want SilentExitError{1}", err, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runExecWith did not finish after releasing stalled host")
	}
	var summary execSummaryJSON
	if err := json.Unmarshal(out.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if summary.Success || len(summary.Results) != 3 {
		t.Fatalf("summary = %+v", summary)
	}
	if r := summary.Results[0]; r.Success || r.ExitCode != nil || !strings.Contains(r.Error, "output exceeded 1048576 bytes") || len(r.Output) != maxExecOutputBytes {
		t.Fatalf("oversized host result = %+v", r)
	}
	if r := summary.Results[1]; !r.Success || r.ExitCode == nil || *r.ExitCode != 0 {
		t.Fatalf("sibling result = %+v", r)
	}
	if r := summary.Results[2]; !r.Success || r.ExitCode == nil || *r.ExitCode != 0 {
		t.Fatalf("stalled sibling result = %+v", r)
	}
	events := readAuditEvents(t, auditPath)
	if len(events) != 7 {
		t.Fatalf("audit events = %d, want 7 (selection+start+completion: 1+3+3): %v", len(events), events)
	}
	completed := map[string]map[string]any{}
	for _, event := range events {
		if event["outcome"] == "failure" || event["outcome"] == "success" {
			completed[event["peer_id"].(string)] = event
		}
	}
	if event := completed["1001"]; event == nil || !strings.Contains(event["error"].(string), "output exceeded 1048576 bytes") {
		t.Fatalf("oversized host audit = %v", event)
	} else if _, ok := event["exit_code"]; ok {
		t.Fatalf("oversized host audit exit_code present: %v", event)
	}
	if event := completed["2002"]; event == nil || event["outcome"] != "success" {
		t.Fatalf("sibling audit = %v", event)
	}
}

func TestExecAuditCompletionRecordedWhileSiblingStalls(t *testing.T) {
	setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{
		Peers: map[string]config.Peer{
			"1001": {Name: "one"},
			"1002": {Name: "two"},
		},
	})
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	cmd, args, _, _ := newExecTestCmd(t, "--json", "--audit-log", auditPath,
		"--parallel", "2", "--target", "1001", "--target", "1002", "--", "true")
	entered := make(chan string, 2)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseHost := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseHost()
	executor := func(_ context.Context, _ execDialBase, host execPeer, _, _ string, _ time.Duration) execHostResult {
		entered <- host.ID
		if host.ID == "1002" {
			<-release
		}
		return execHostResult{ID: host.ID, Success: true, ExitCode: intPtr(0), DurationMs: 1}
	}
	resultCh := make(chan error, 1)
	go func() {
		resultCh <- runExecWith(cmd, args, executor)
	}()
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("executors did not start")
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		events := readAuditEventsLocked(t, auditPath)
		var started1001, completed1001, started1002, completed1002 bool
		for _, event := range events {
			id, _ := event["peer_id"].(string)
			outcome, _ := event["outcome"].(string)
			switch {
			case id == "1001" && outcome == "started":
				started1001 = true
			case id == "1001" && outcome == "success":
				completed1001 = true
			case id == "1002" && outcome == "started":
				started1002 = true
			case id == "1002" && outcome == "success":
				completed1002 = true
			}
		}
		if started1001 && completed1001 && started1002 {
			if completed1002 {
				t.Fatal("stalled host completion appeared before release")
			}
			break
		}
		if time.Now().After(deadline) {
			releaseHost()
			t.Fatalf("finished host audit records not visible while sibling stalled: %v", events)
		}
		time.Sleep(10 * time.Millisecond)
	}
	releaseHost()
	select {
	case err := <-resultCh:
		if err != nil {
			t.Fatalf("runExecWith returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runExecWith did not finish after releasing stalled host")
	}
	events := readAuditEvents(t, auditPath)
	if len(events) != 5 {
		t.Fatalf("audit events = %d, want 5 (selection+start+completion per host): %v", len(events), events)
	}
}

func TestExecInvalidAuditPathBlocksDiscoveryNetwork(t *testing.T) {
	setupExecTestEnv(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"tok"}`))
	}))
	defer srv.Close()
	saveExecTestConfig(t, &config.Config{
		APIServer:   srv.URL,
		APIUsername: "u",
		APIPassword: "p",
		Peers:       map[string]config.Peer{"1001": {Name: "one"}},
		Tags:        map[string][]string{"1001": {"prod"}},
	})
	badPath := filepath.Join(t.TempDir(), "missing", "audit.jsonl")
	cmd, args, _, _ := newExecTestCmd(t, "--audit-log", badPath, "--tag", "prod", "--", "true")
	err := runExecWith(cmd, args, func(context.Context, execDialBase, execPeer, string, string, time.Duration) execHostResult {
		t.Fatal("executor must not run with invalid audit path")
		return execHostResult{}
	})
	if err == nil || !strings.Contains(err.Error(), "audit-log") {
		t.Fatalf("error = %v, want audit-log failure", err)
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("API server received %d request(s) before audit validation", got)
	}
}

func TestExecTagSelectionChecksAPIServerPolicyBeforeRequest(t *testing.T) {
	setupExecTestEnv(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"tok"}`))
	}))
	defer srv.Close()
	saveExecTestConfig(t, &config.Config{
		APIServer:   srv.URL,
		APIUsername: "u",
		APIPassword: "p",
		Peers:       map[string]config.Peer{"1001": {Name: "one"}},
		Tags:        map[string][]string{"1001": {"prod"}},
	})
	policyPath := writePolicyFile(t, `{"version":1,"allow_exec":true,"allowed_servers":["rs-ny.rustdesk.com:21116"],"allowed_peers":["1001"]}`)
	cmd, _, _, _ := newExecTestCmd(t, "--policy", policyPath)
	_, err := selectExecPeersWith(cmd, nil, []string{"prod"}, false, nil)
	if err == nil || !isPolicyError(err) {
		t.Fatalf("error = %T %v, want API server policy denial", err, err)
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("API server received %d request(s) before policy denial", got)
	}
}

func TestExecJSONNonRemoteFailureOmitsExitCode(t *testing.T) {
	setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{
		Peers: map[string]config.Peer{
			"1001": {Name: "one"},
			"2002": {Name: "two"},
		},
	})
	cmd, args, out, _ := newExecTestCmd(t, "--json", "--target", "1001", "--target", "2002", "--", "true")
	executor := func(_ context.Context, _ execDialBase, host execPeer, _, _ string, _ time.Duration) execHostResult {
		if host.ID == "1001" {
			return execHostResult{ID: host.ID, Success: false, Error: "connection refused", DurationMs: 2}
		}
		return execHostResult{ID: host.ID, Success: true, ExitCode: intPtr(0), DurationMs: 3}
	}
	err := runExecWith(cmd, args, executor)
	var silent *SilentExitError
	if !errors.As(err, &silent) || silent.Code != 1 {
		t.Fatalf("aggregate error = %T %v, want SilentExitError{1}", err, err)
	}
	var raw struct {
		Success bool             `json:"success"`
		Results []map[string]any `json:"results"`
	}
	if err := json.Unmarshal(out.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if raw.Success || len(raw.Results) != 2 {
		t.Fatalf("raw summary = %+v", raw)
	}
	if _, ok := raw.Results[0]["exit_code"]; ok {
		t.Fatalf("non-remote failure included exit_code: %v", raw.Results[0])
	}
	if code, ok := raw.Results[1]["exit_code"]; !ok || code != float64(0) {
		t.Fatalf("remote success exit_code = %v ok=%v, want 0", code, ok)
	}
}
