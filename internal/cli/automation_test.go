package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type consoleFixture struct {
	io.Reader
	io.Writer
}

func TestPowerShellFrames(t *testing.T) {
	for _, tc := range []struct {
		tail string
		code int
	}{{"exit:1:0!", 0}, {"exit:1:7!", 7}, {"exit:2:0!", -1}, {"exit:1:!", -1}, {"", -1}, {"ready!", -1}} {
		var sent, out bytes.Buffer
		wire := "profile warning\r\nPS> echo tag:ready!\r\n\x1b[32mtag:ready!\x1b[0m\r\nnoise\r\ntag:0:" + base64.StdEncoding.EncodeToString([]byte("こんにちは")) + "!\r\ntag:" + tc.tail + "\n"
		err := readPowerShell(consoleFixture{strings.NewReader(wire), &sent}, &out, "tag:", "", "once")
		var status *CommandExitError
		if sent.String() != "once" || out.String() != "こんにちは" || (err == nil) != (tc.code == 0) || tc.code > 0 && (!errors.As(err, &status) || status.Code != tc.code) {
			t.Fatalf("%s: %v, %q, %q", tc.tail, err, sent.String(), out.String())
		}
	}
}

func TestNativeWindowsPowerShell(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("requires Windows PowerShell")
	}
	t.Run("Windows PowerShell", func(t *testing.T) {
		t.Parallel()
		testNativePowerShell(t, filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"))
	})
	t.Run("PowerShell 7", func(t *testing.T) {
		t.Parallel()
		binary, err := exec.LookPath("pwsh.exe")
		if err != nil {
			t.Skip("pwsh.exe not installed")
		}
		testNativePowerShell(t, binary)
	})
}

func testNativePowerShell(t *testing.T, binary string) {
	dir := t.TempDir()
	wd := filepath.Join(dir, "space 文")
	if err := os.Mkdir(wd, 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, src, want string
		opts            shCommandOptions
		code            int
	}{
		{"unicode", `[Console]::Write("中文 'fmt'")` + "\n" + `[Console]::Write($env:VALUE);[Console]::Write([Console]::In.ReadToEnd());[Console]::Write($PWD.Path)`, "中文 'fmt'a '$文data" + wd, shCommandOptions{HasDir: true, Dir: wd, Env: []shEnvVar{{Key: "VALUE", Value: "a '$文"}}, HasStdin: true, Stdin: []byte("data")}, 0},
		{"exit", `[Console]::Write('before');exit 17`, "before", shCommandOptions{}, 17},
		{"empty stdin", `[Console]::Write('length='+[Console]::In.ReadToEnd().Length)`, "length=0", shCommandOptions{HasStdin: true, Stdin: []byte{}}, 0},
		{"failure", `throw 'failure'`, "failure", shCommandOptions{}, 1},
		{"script", `[Console]::Write($args[0]);exit 9`, "a'b $文", shCommandOptions{Interpreter: "powershell", Args: []string{"a'b $文"}}, 9},
		{"same PowerShell", `[Console]::Write([Diagnostics.Process]::GetCurrentProcess().MainModule.ModuleName)`, filepath.Base(binary), shCommandOptions{}, 0},
		{"handled", `cmd.exe /c exit 7; if ($LASTEXITCODE -eq 7) { [Console]::Write('handled') }`, "handled", shCommandOptions{Interpreter: "powershell"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			runner, payload, err := psRequest(tc.src, tc.opts, "tag:")
			if err != nil {
				t.Fatal(err)
			}
			child := exec.CommandContext(ctx, binary, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", runner)
			child.Env = append(os.Environ(), "TEMP="+dir, "TMP="+dir)
			child.Stdin = strings.NewReader(strings.ReplaceAll(payload, "\r", "\r\n"))
			wire, err := child.CombinedOutput()
			if err != nil {
				t.Fatalf("runner %v: %s", err, wire)
			}
			var out bytes.Buffer
			err = readPowerShell(consoleFixture{bytes.NewReader(wire), io.Discard}, &out, "tag:", "", payload)
			var status *CommandExitError
			code := 0
			if errors.As(err, &status) {
				code = status.Code
			} else if err != nil {
				t.Fatalf("%v: %.500s", err, wire)
			}
			if tc.opts.Interpreter == "powershell" && code != 0 && strings.Contains(out.String(), "PSSecurityException") {
				t.Log("execution policy denied unsigned script")
			} else if code != tc.code || !strings.Contains(out.String(), tc.want) {
				t.Fatalf("code=%d output=%q", code, out.String())
			}
			if leftovers, _ := filepath.Glob(filepath.Join(dir, "*.ps1")); len(leftovers) != 0 {
				t.Fatal("script not cleaned up")
			}
		})
	}
}

func TestScriptInputs(t *testing.T) {
	for _, src := range []string{"-", "file"} {
		root := newContractRoot(t)
		cmd := findContractCommand(t, root, "sh")
		cmd.Flags().Set("interpreter", "sh")
		text := "printf '%s' \"$1\"; cat; exit 7\n"
		if src == "-" {
			cmd.SetIn(strings.NewReader(text))
		} else {
			src = filepath.Join(t.TempDir(), "test space.sh")
			if err := os.WriteFile(src, []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
		}
		opts := shCommandOptions{HasStdin: true, Stdin: []byte("stdin")}
		if _, err := loadScript(cmd, src, []string{"a\tb"}, &opts); err == nil {
			t.Fatal("accepted PTY control character")
		}
		command, err := loadScript(cmd, src, []string{"a'b; $(false)"}, &opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := executeTerminal(nil, "Windows", io.Discard, command, opts); !errors.Is(err, errUnsupportedShell) {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" {
			out, err := runShScriptLocal(t, command, opts)
			var code *CommandExitError
			if !errors.As(err, &code) || code.Code != 7 || out != "a'b; $(false)stdin" {
				t.Fatalf("%q %v", out, err)
			}
		}
	}
}

func TestExecCompletionAuditKeepsResults(t *testing.T) {
	setupExecTestEnv(t)
	dir := t.TempDir()
	audit := filepath.Join(dir, "audit.jsonl")
	cmd, args, out, _ := newExecTestCmd(t, "--audit-log", audit, "--json", "--target", "123456789", "--", "true")
	err := runExecWith(cmd, args, func(_ context.Context, _ execDialBase, host execPeer, _ string, _ string, _ time.Duration) execHostResult {
		if e := os.Rename(audit, audit+".saved"); e != nil {
			t.Error(e)
		}
		if e := os.Mkdir(audit, 0700); e != nil {
			t.Error(e)
		}
		return execHostResult{ID: host.ID, Success: true, ExitCode: intPtr(0), Output: "ok"}
	})
	var summary execSummaryJSON
	if err == nil || json.Unmarshal(out.Bytes(), &summary) != nil || summary.Success || summary.Error == "" || len(summary.Results) != 1 || summary.Results[0].Output != "ok" || summary.Results[0].ExitCode == nil {
		t.Fatalf("%v: %s", err, out.String())
	}
}

func TestResultStates(t *testing.T) {
	for _, tc := range []struct {
		err         error
		kind, state string
	}{{nil, "", "confirmed"}, {io.EOF, "transport", "unknown"}, {context.DeadlineExceeded, "timeout", "unknown"}, {context.Canceled, "cancelled", "unknown"}, {errUnsupportedShell, "unsupported", "not_started"}, {&CommandExitError{7}, "remote_exit", "confirmed"}} {
		r := commandResult("fixture", time.Now(), &boundedOutputWriter{}, true, tc.err)
		if r.FailureKind != tc.kind || r.Completion != tc.state || !r.Merged || (r.ExitCode != nil) != (tc.state == "confirmed") {
			t.Fatalf("%+v", r)
		}
	}
}

func TestLocalAutomationRejections(t *testing.T) {
	for _, tc := range []struct {
		args []string
		kind string
	}{
		{[]string{"sh", "--policy", filepath.Join(t.TempDir(), "absent"), "--", "true"}, "local"},
		{[]string{"cp", "--skip", "--verify", "-d", "down", "file", "destination"}, ""},
	} {
		root := newContractRoot(t)
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetArgs(append([]string{"--json", "-c", "123456789"}, tc.args...))
		err := root.Execute()
		var result execHostResult
		if err == nil || json.Unmarshal(out.Bytes(), &result) != nil || result.Success || result.Error == "" || result.FailureKind != tc.kind || result.ExitCode != nil {
			t.Fatalf("%v %q", err, out.String())
		}
	}
}

// Captured from Windows 11: ConPTY moved the cursor to the next row instead of sending a newline.
func TestPowerShellCursorMoveAsNewline(t *testing.T) {
	var sent, out bytes.Buffer
	wire := "PS> 'tag:'+'boot!')\x1b[4;1H\x1b[?25h\x1b[mtag:boot!\r\nPS> \x1b[6;1Htag:ready!\r\n" +
		"tag:0:" + base64.StdEncoding.EncodeToString([]byte("a")) + "!\x1b[8;1Htag:1:" + base64.StdEncoding.EncodeToString([]byte("b")) + "!\r\ntag:exit:2:0!\r\n"
	err := readPowerShell(consoleFixture{strings.NewReader(wire), &sent}, &out, "tag:", "runner", "payload")
	if err != nil || sent.String() != "runnerpayload" || out.String() != "ab" {
		t.Fatalf("%v, %q, %q", err, sent.String(), out.String())
	}
}
