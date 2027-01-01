package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/4nkitd/rustdesk-cli/internal/cli"
	"github.com/4nkitd/rustdesk-cli/internal/hbb"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func TestExitContractHelperProcess(t *testing.T) {
	if os.Getenv("RDC_EXIT_CONTRACT_HELPER") != "1" {
		return
	}
	var args []string
	for i, arg := range os.Args {
		if arg == "--" {
			args = os.Args[i+1:]
			break
		}
	}
	if len(args) == 0 {
		t.Fatal("missing helper mode")
	}
	switch args[0] {
	case "main":
		os.Args = append([]string{"rdcli"}, args[1:]...)
		main()
		os.Exit(0)
	case "remote":
		if len(args) != 2 {
			t.Fatal("missing remote exit code")
		}
		code, err := strconv.Atoi(args[1])
		if err != nil {
			t.Fatal(err)
		}
		err = fmt.Errorf("sh: %w", fmt.Errorf("terminal: %w", &cli.CommandExitError{Code: code}))
		os.Exit(commandExitCode(err))
	case "wrapped-usage":
		os.Exit(commandExitCode(fmt.Errorf("command: %w", &cli.UsageError{})))
	case "wrapped-runtime":
		os.Exit(commandExitCode(fmt.Errorf("command: %w", errors.New("transport failed"))))
	default:
		t.Fatalf("unknown helper mode %q", args[0])
	}
}

func runExitContractProcess(t *testing.T, brokenConfig bool, args ...string) (int, string, string) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	configPath := filepath.Join(home, "rdcli.toml")
	if brokenConfig {
		if err := os.Mkdir(configPath, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	commandArgs := append([]string{"-test.run=^TestExitContractHelperProcess$", "--"}, args...)
	cmd := exec.CommandContext(ctx, executable, commandArgs...)
	cmd.Dir = home
	cmd.Env = []string{
		"RDC_EXIT_CONTRACT_HELPER=1",
		"HOME=" + home,
		"USERPROFILE=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(home, ".config"),
		"APPDATA=" + filepath.Join(home, "AppData", "Roaming"),
		"LOCALAPPDATA=" + filepath.Join(home, "AppData", "Local"),
		"TMPDIR=" + home,
		"TMP=" + home,
		"TEMP=" + home,
		"RDC_CONFIG=" + configPath,
	}
	// Under `go test -cover` the helper is the instrumented binary too. Without
	// a destination it writes "GOCOVERDIR not set" to stderr, which these tests
	// assert on. Point it at a scratch directory instead of dropping coverage.
	if covDir, err := os.MkdirTemp("", "rdcli-covdata-"); err == nil {
		t.Cleanup(func() { os.RemoveAll(covDir) })
		cmd.Env = append(cmd.Env, "GOCOVERDIR="+covDir)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("helper timed out: %v; stdout=%q stderr=%q", ctx.Err(), stdout.String(), stderr.String())
	}
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("start helper: %v", err)
		}
		code = exitErr.ExitCode()
	}
	return code, stdout.String(), stderr.String()
}

func TestExitContractUsageErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"missing_argument", []string{"connect"}, "usage: rdcli connect <id|name|tag>"},
		{"extra_argument", []string{"disconnect", "123456789", "extra"}, "usage: rdcli disconnect <id|name|tag>"},
		{"missing_target", []string{"ls"}, "no machine specified"},
		{"empty_target", []string{"ls", ""}, "machine reference must not be empty"},
		{"blank_target", []string{"ping", "   "}, "machine reference must not be empty"},
		{"unknown_target", []string{"ping", "no-such-machine-reference"}, "unknown machine reference"},
		{"empty_tag", []string{"tag", "add", "123456789", ""}, "tag must not be empty"},
		{"missing_output", []string{"screenshot"}, "screenshot requires --output"},
		{"unknown_command", []string{"exit-contract-unknown-command"}, "unknown command"},
		{"unknown_auth_command", []string{"auth", "exit-contract-unknown-command"}, "unknown command"},
		{"unknown_tag_command", []string{"tag", "exit-contract-unknown-command"}, "unknown command"},
		{"unknown_root_flag", []string{"--exit-contract-unknown-flag"}, "unknown flag"},
		{"unknown_command_flag", []string{"screenshot", "--exit-contract-unknown-flag"}, "unknown flag"},
		{"invalid_bool", []string{"version", "--json=not-a-bool"}, "invalid argument"},
		{"invalid_duration", []string{"version", "--timeout=not-a-duration"}, "invalid argument"},
		{"missing_flag_value", []string{"version", "--timeout"}, "flag needs an argument"},
		{"cobra_missing_argument", []string{"auth", "set"}, "usage: rdcli auth set <token> | rdcli auth set --stdin"},
		{"auth_trust_missing_target", []string{"auth", "trust"}, "usage: rdcli auth trust"},
		{"auth_forget_missing_target", []string{"auth", "forget"}, "usage: rdcli auth forget"},
		{"auth_trust_redundant_flag", []string{"auth", "trust", "123456789", "--trust-device"}, "--trust-device"},
		{"auth_forget_trust_flag", []string{"auth", "forget", "123456789", "--trust-device"}, "--trust-device"},
		{"auth_trust_two_targets", []string{"-c", "123456789", "auth", "trust", "987654321"}, "usage: rdcli auth trust"},
		{"auth_forget_two_targets", []string{"-c", "123456789", "auth", "forget", "987654321"}, "usage: rdcli auth forget"},
		{"config_group_trust_flag", []string{"config", "--trust-device"}, "--trust-device"},
		{"completion_trust_flag", []string{"completion", "bash", "--trust-device"}, "--trust-device"},
		{"help_trust_flag", []string{"help", "--trust-device"}, "--trust-device"},
		{"cobra_extra_argument", []string{"screenshot", "first", "second"}, "accepts at most 1 arg(s), received 2"},
		{"conflicting_flags", []string{"cp", "--overwrite", "--skip"}, "none of the others can be"},
		{"completion_extra_argument", []string{"completion", "bash", "extra"}, "unknown command"},
		{"exec_missing_command", []string{"exec", "--target", "123456789"}, "usage: rdcli exec"},
		{"exec_missing_selector", []string{"exec", "--", "echo", "hi"}, "at least one --target or --tag"},
		{"exec_bad_parallel", []string{"exec", "--target", "123456789", "--parallel", "0", "--", "echo", "hi"}, "--parallel"},
		{"exec_bad_command_timeout", []string{"exec", "--target", "123456789", "--command-timeout", "0s", "--", "echo", "hi"}, "--command-timeout"},
		{"bench_missing_target", []string{"bench"}, "no machine specified"},
		{"bench_bad_samples", []string{"bench", "--samples", "0", "123456789"}, "--samples"},
		{"bench_high_samples", []string{"bench", "--samples", "51", "123456789"}, "--samples"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runExitContractProcess(t, false, append([]string{"main"}, tc.args...)...)
			if code != 2 {
				t.Errorf("usage errors must exit 2, runtime errors exit 1: got %d; stderr=%q", code, stderr)
			}
			if stdout != "" {
				t.Errorf("stdout = %q; want empty", stdout)
			}
			if !strings.Contains(stderr, tc.want) || strings.Count(stderr, "\n") != 1 {
				t.Errorf("stderr = %q; want one diagnostic containing %q", stderr, tc.want)
			}
		})
	}
}

// info and doctor report a failed resolution as a structured diagnostic on
// stdout, but it is still a usage error and must exit 2 like every other
// command. A config that cannot load is not, and keeps exit 1.
func TestExitContractDiagnosticsResolution(t *testing.T) {
	for _, tc := range []struct {
		name   string
		broken bool
		args   []string
		want   int
	}{
		{"info_unknown", false, []string{"main", "info", "no-such-machine-reference"}, 2},
		{"info_blank", false, []string{"main", "info", "   "}, 2},
		{"doctor_json_unknown", false, []string{"main", "doctor", "--json", "no-such-machine-reference"}, 2},
		{"doctor_connect_unknown", false, []string{"main", "-c", "no-such-machine-reference", "doctor"}, 2},
		// The reference resolves offline as a raw ID, so only the extra argument fails.
		{"info_connect_extra", false, []string{"main", "-c", "123456789", "info", "extra"}, 2},
		{"info_broken_config", true, []string{"main", "info", "123456789"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runExitContractProcess(t, tc.broken, tc.args...)
			if code != tc.want {
				t.Fatalf("exit = %d, want %d; stdout=%q stderr=%q", code, tc.want, stdout, stderr)
			}
			if !strings.Contains(stdout, "resolve") || !strings.Contains(stderr, "could not resolve one peer target") {
				t.Fatalf("diagnostic output changed: stdout=%q stderr=%q", stdout, stderr)
			}
		})
	}
}

func TestExitContractBench(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		done := make(chan error, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				done <- err
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			sc := hbb.NewSecureConn(conn)
			write := func(msg *pb.Message) error {
				data, err := proto.Marshal(msg)
				if err != nil {
					return err
				}
				_, err = sc.Write(data)
				return err
			}
			read := func() (*pb.Message, error) {
				raw, err := sc.ReadMessage()
				if err != nil {
					return nil, err
				}
				msg := &pb.Message{}
				if err := proto.Unmarshal(raw, msg); err != nil {
					return nil, err
				}
				return msg, nil
			}
			if _, err := read(); err != nil {
				done <- err
				return
			}
			if err := write(&pb.Message{Union: &pb.Message_Hash{Hash: &pb.Hash{Salt: "salt", Challenge: "challenge"}}}); err != nil {
				done <- err
				return
			}
			if _, err := read(); err != nil {
				done <- err
				return
			}
			if err := write(&pb.Message{Union: &pb.Message_LoginResponse{LoginResponse: &pb.LoginResponse{
				Union: &pb.LoginResponse_PeerInfo{PeerInfo: &pb.PeerInfo{Version: "1.4.1"}},
			}}}); err != nil {
				done <- err
				return
			}
			const samples = 2
			for i := 0; i < samples; i++ {
				msg, err := read()
				if err != nil {
					done <- err
					return
				}
				if msg.GetTestDelay() == nil || !msg.GetTestDelay().GetFromClient() {
					done <- errors.New("expected TestDelay request")
					return
				}
				if err := write(msg); err != nil {
					done <- err
					return
				}
			}
			if _, err := read(); err == nil {
				done <- errors.New("benchmark left connection open")
				return
			}
			done <- nil
		}()
		addr := ln.Addr().String()
		code, stdout, stderr := runExitContractProcess(t, false, "main", "bench", "--yes", "--samples", "2", "--timeout", "2s", "--json", addr)
		if code != 0 || (stderr != "" && !strings.Contains(stderr, "warning: connection is unencrypted")) {
			t.Fatalf("exit = %d stderr=%q stdout=%q", code, stderr, stdout)
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(stdout), &obj); err != nil {
			t.Fatalf("invalid JSON %q: %v", stdout, err)
		}
		if obj["version"] != float64(1) || obj["id"] != addr || obj["transport"] != "direct" || obj["secured"] != false || obj["samples"] != float64(2) {
			t.Fatalf("unexpected bench JSON: %v", obj)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("mock peer did not finish")
		}
	})

	t.Run("stalled peer exits 1", func(t *testing.T) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		closed := make(chan struct{})
		go func() {
			defer close(closed)
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			var buf [1]byte
			for {
				if _, err := conn.Read(buf[:]); err != nil {
					return
				}
			}
		}()
		code, stdout, stderr := runExitContractProcess(t, false, "main", "bench", "--yes", "--samples", "1", "--timeout", "150ms", "--json", ln.Addr().String())
		if code != 1 {
			t.Fatalf("exit = %d, want 1; stdout=%q stderr=%q", code, stdout, stderr)
		}
		if !strings.Contains(stderr, "bench:") {
			t.Fatalf("stderr = %q, want bench failure", stderr)
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(stdout), &obj); err != nil {
			t.Fatalf("invalid error JSON %q: %v", stdout, err)
		}
		if obj["version"] != float64(1) || obj["success"] != false || !strings.Contains(fmt.Sprint(obj["error"]), "bench:") {
			t.Fatalf("unexpected error JSON: %v", obj)
		}
		select {
		case <-closed:
		case <-time.After(time.Second):
			t.Fatal("stalled peer connection was not closed")
		}
	})
}

func TestExitContractStatus(t *testing.T) {
	t.Run("local json exit 0", func(t *testing.T) {
		code, stdout, stderr := runExitContractProcess(t, false, "main", "status", "--json")
		if code != 0 || stderr != "" {
			t.Fatalf("got exit=%d stderr=%q; want exit=0 and empty stderr; stdout=%q", code, stderr, stdout)
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(stdout), &obj); err != nil {
			t.Fatalf("invalid JSON %q: %v", stdout, err)
		}
		if obj["version"] != float64(1) || obj["ok"] != true {
			t.Fatalf("unexpected status JSON: %v", obj)
		}
	})

	t.Run("local plain exit 0", func(t *testing.T) {
		code, stdout, stderr := runExitContractProcess(t, false, "main", "status")
		if code != 0 || stderr != "" || !strings.Contains(stdout, "config: missing") || !strings.Contains(stdout, "Hints:\n") {
			t.Fatalf("got exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("unusable config exits 1", func(t *testing.T) {
		code, stdout, stderr := runExitContractProcess(t, true, "main", "status", "--json")
		if code != 1 || stderr != "" {
			t.Fatalf("got exit=%d stderr=%q; want silent exit=1; stdout=%q", code, stderr, stdout)
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(stdout), &obj); err != nil {
			t.Fatalf("invalid JSON %q: %v", stdout, err)
		}
		if obj["version"] != float64(1) || obj["ok"] != false {
			t.Fatalf("unexpected status JSON: %v", obj)
		}
	})

	t.Run("usage error exits 2", func(t *testing.T) {
		code, stdout, stderr := runExitContractProcess(t, false, "main", "status", "123456789", "987654321")
		if code != 2 || stdout != "" || stderr == "" {
			t.Fatalf("got exit=%d stdout=%q stderr=%q; want exit=2, empty stdout and a stderr diagnostic", code, stdout, stderr)
		}
	})
}

func TestExitContractRuntimeError(t *testing.T) {
	code, stdout, stderr := runExitContractProcess(t, true, "main", "auth", "status")
	if code != 1 || stdout != "" || stderr != "auth: could not load config\n" {
		t.Fatalf("got exit=%d stdout=%q stderr=%q; want exit=1 and only the config error on stderr", code, stdout, stderr)
	}
}

func TestExitContractWrappedErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want int
	}{
		{"usage", []string{"wrapped-usage"}, 2},
		{"runtime", []string{"wrapped-runtime"}, 1},
		{"remote_one", []string{"remote", "1"}, 1},
		{"remote_usage_status", []string{"remote", "2"}, 2},
		{"remote_twenty_seven", []string{"remote", "27"}, 27},
		{"remote_max", []string{"remote", "255"}, 255},
		{"remote_negative", []string{"remote", "-1"}, 1},
		{"remote_zero", []string{"remote", "0"}, 1},
		{"remote_overflow", []string{"remote", "256"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runExitContractProcess(t, false, tc.args...)
			if code != tc.want || stdout != "" || stderr != "" {
				t.Fatalf("got exit=%d stdout=%q stderr=%q; want exit=%d and no output from exit-code mapping", code, stdout, stderr, tc.want)
			}
		})
	}
}

func TestExitContractSuccessOutput(t *testing.T) {
	code, stdout, stderr := runExitContractProcess(t, false, "main", "auth", "logout")
	if code != 0 || stdout != "no token stored\n" || stderr != "" {
		t.Fatalf("got exit=%d stdout=%q stderr=%q; want exit=0 and only the logout result on stdout", code, stdout, stderr)
	}
}

func TestExitContractCommandGroupHelp(t *testing.T) {
	for _, args := range [][]string{{"main"}, {"main", "auth"}, {"main", "tag"}, {"main", "clipboard"}, {"main", "completion"}} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			code, stdout, stderr := runExitContractProcess(t, true, args...)
			if code != 0 || stderr != "" || !strings.Contains(stdout, "Usage:") {
				t.Fatalf("got exit=%d stdout=%q stderr=%q; want exit=0 and only help on stdout", code, stdout, stderr)
			}
		})
	}
}

func TestExitContractHelpWithoutCredentials(t *testing.T) {
	for _, name := range []string{
		"", "connect", "disconnect", "auth", "version", "ping", "status", "bench", "tunnel", "ls", "cp",
		"sh", "exec", "devices", "tag", "import-gui", "import", "clipboard", "info", "doctor",
		"mkdir", "rm", "rename", "screenshot",
	} {
		t.Run("help_"+name, func(t *testing.T) {
			args := []string{"main"}
			if name != "" {
				args = append(args, name)
			}
			args = append(args, "--help")
			code, stdout, stderr := runExitContractProcess(t, true, args...)
			if code != 0 || stderr != "" {
				t.Fatalf("got exit=%d stderr=%q; want exit=0 and empty stderr", code, stderr)
			}
			for _, want := range []string{"Usage:", "rdcli", "--timeout"} {
				if !strings.Contains(stdout, want) {
					t.Errorf("help missing %q: %q", want, stdout)
				}
			}
		})
	}
}

func TestExitContractVersionWithoutCredentials(t *testing.T) {
	code, stdout, stderr := runExitContractProcess(t, true, "main", "version")
	if code != 0 || stderr != "" || !regexp.MustCompile(`\Ardcli \S+\n\z`).MatchString(stdout) {
		t.Fatalf("got exit=%d stdout=%q stderr=%q; want exit=0 and only a version line on stdout", code, stdout, stderr)
	}
}
