package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/4nkitd/rustdesk-cli/internal/config"
)

func runSecretCLI(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	root := NewRootCmd()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetIn(strings.NewReader(stdin))
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), err
}

func secretTestConfig(t *testing.T, password string) (string, []byte) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	t.Setenv("APPDATA", dir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, ".config"))
	t.Setenv("RDC_CONFIG", path)
	t.Setenv("RDC_PASSWORD", "")
	t.Setenv("RDC_TOKEN", "")
	cfg := &config.Config{
		Peers: map[string]config.Peer{},
		Tags:  map[string][]string{},
	}
	cfg.SetPeersPassword("123456789", password)
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, before
}

func TestConnectRequiresPasswordWithoutWipingSaved(t *testing.T) {
	path, before := secretTestConfig(t, "saved-secret")
	out, err := runSecretCLI(t, "", "connect", "123456789")
	var usage *UsageError
	if !errors.As(err, &usage) {
		t.Fatalf("connect without a password error = %v, want usage error", err)
	}
	if strings.Contains(out, "saved-secret") || strings.Contains(err.Error(), "saved-secret") {
		t.Fatal("secret leaked in connect failure")
	}
	after, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("connect without a password changed config bytes")
	}
}

func TestConnectExplicitEmptyPasswordSuppressesEnv(t *testing.T) {
	path, before := secretTestConfig(t, "saved-secret")
	t.Setenv("RDC_PASSWORD", "env-secret")
	_, err := runSecretCLI(t, "", "connect", "123456789", "--password", "")
	if err == nil {
		t.Fatal("connect accepted an empty password")
	}
	var usage *UsageError
	if !errors.As(err, &usage) {
		t.Fatalf("error = %v, want usage error", err)
	}
	if strings.Contains(err.Error(), "env-secret") {
		t.Fatal("env secret leaked in error")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("connect with empty password changed config")
	}
}

func TestConnectPasswordSources(t *testing.T) {
	dir := t.TempDir()
	passwordFile := filepath.Join(dir, "pw.txt")
	if err := os.WriteFile(passwordFile, []byte("file-secret\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		args  []string
		stdin string
		env   string
		want  string
	}{
		{name: "flag", args: []string{"--password", "flag-secret"}, want: "flag-secret"},
		{name: "short flag", args: []string{"-p", "short-secret"}, want: "short-secret"},
		{name: "env", env: "env-secret", want: "env-secret"},
		{name: "stdin", args: []string{"--password-stdin"}, stdin: "stdin-secret\n", want: "stdin-secret"},
		{name: "file", args: []string{"--password-file", passwordFile}, want: "file-secret"},
		{name: "flag overrides env", args: []string{"--password", "flag-secret"}, env: "env-secret", want: "flag-secret"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, _ := secretTestConfig(t, "old-secret")
			t.Setenv("RDC_PASSWORD", tc.env)
			args := append([]string{"connect", "123456789"}, tc.args...)
			out, err := runSecretCLI(t, tc.stdin, args...)
			if err != nil {
				t.Fatalf("connect failed: %v", err)
			}
			if !strings.Contains(out, "connected to 123456789") {
				t.Fatalf("connect output did not use cmd output: %q", out)
			}
			cfg, err := config.Load()
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.PasswordForPeer("123456789"); got != tc.want {
				t.Fatalf("saved password mismatch (len got %d, want %d)", len(got), len(tc.want))
			}
			if info, err := os.Stat(path); err != nil {
				t.Fatal(err)
			} else if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
				t.Fatalf("saved config permissions = %o", info.Mode().Perm())
			}
		})
	}
}

func TestConnectClear(t *testing.T) {
	_, _ = secretTestConfig(t, "saved-secret")
	out, err := runSecretCLI(t, "", "connect", "123456789", "--clear")
	if err != nil {
		t.Fatalf("connect --clear failed: %v", err)
	}
	if !strings.Contains(out, "connected to 123456789") {
		t.Fatalf("output = %q", out)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.PasswordForPeer("123456789"); got != "" {
		t.Fatalf("password after --clear = %q", got)
	}
	if _, err := runSecretCLI(t, "", "connect", "123456789", "--clear", "--password", "x"); err == nil {
		t.Fatal("--clear with --password accepted")
	}
}

func TestConnectRejectsConflictingAndEmptyPasswordSources(t *testing.T) {
	dir := t.TempDir()
	passwordFile := filepath.Join(dir, "pw.txt")
	if err := os.WriteFile(passwordFile, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		args  []string
		stdin string
	}{
		{"flag and stdin", []string{"--password", "canary-secret", "--password-stdin"}, "canary-stdin\n"},
		{"flag and file", []string{"--password", "canary-secret", "--password-file", passwordFile}, ""},
		{"stdin and file", []string{"--password-stdin", "--password-file", passwordFile}, "canary-stdin\n"},
		{"empty stdin", []string{"--password-stdin"}, "\n"},
		{"whitespace stdin", []string{"--password-stdin"}, "   \n"},
		{"empty file", []string{"--password-file", passwordFile}, ""},
		{"whitespace flag", []string{"--password", "   "}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, before := secretTestConfig(t, "saved-secret")
			if tc.name == "empty file" {
				if err := os.WriteFile(passwordFile, []byte("\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			args := append([]string{"connect", "123456789"}, tc.args...)
			_, err := runSecretCLI(t, tc.stdin, args...)
			var usage *UsageError
			if !errors.As(err, &usage) {
				t.Fatalf("error = %v, want usage error", err)
			}
			for _, secret := range []string{"canary-secret", "canary-stdin"} {
				if strings.Contains(err.Error(), secret) {
					t.Fatal("secret leaked in error")
				}
			}
			cfg, err := config.Load()
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.PasswordForPeer("123456789"); got != "saved-secret" {
				t.Fatalf("password changed to %q", got)
			}
			data, readErr := os.ReadFile(config.Path())
			if readErr != nil || !bytes.Equal(before, data) {
				t.Fatal("failed connect changed config bytes")
			}
		})
	}
}

func TestConnectRejectsNonRegularPasswordFile(t *testing.T) {
	dir := t.TempDir()
	dirPath := filepath.Join(dir, "pw-dir")
	if err := os.Mkdir(dirPath, 0o700); err != nil {
		t.Fatal(err)
	}
	realFile := filepath.Join(dir, "pw.txt")
	if err := os.WriteFile(realFile, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "pw-link")
	if err := os.Symlink(realFile, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	for _, path := range []string{dirPath, link} {
		_, before := secretTestConfig(t, "saved-secret")
		_, err := runSecretCLI(t, "", "connect", "123456789", "--password-file", path)
		var usage *UsageError
		if !errors.As(err, &usage) {
			t.Fatalf("--password-file %s error = %v, want usage error", filepath.Base(path), err)
		}
		after, _ := os.ReadFile(config.Path())
		if !bytes.Equal(before, after) {
			t.Fatalf("--password-file %s changed config", filepath.Base(path))
		}
	}
}

func TestAuthSetStdinAndValidation(t *testing.T) {
	dir := t.TempDir()
	home := dir
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", home)
	t.Setenv("RDC_CONFIG", filepath.Join(dir, "config.toml"))
	out, err := runSecretCLI(t, "stdin-token\n", "auth", "set", "--stdin")
	if err != nil {
		t.Fatalf("auth set --stdin failed: %v", err)
	}
	if out != "token saved\n" {
		t.Fatalf("unexpected output %q", out)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AccessToken != "stdin-token" {
		t.Fatalf("stored token mismatch")
	}

	if _, err := runSecretCLI(t, "", "auth", "set", "positional-token"); err != nil {
		t.Fatalf("auth set positional failed: %v", err)
	}
	cfg, _ = config.Load()
	if cfg.AccessToken != "positional-token" {
		t.Fatal("positional token not stored")
	}

	for _, tc := range []struct {
		name  string
		stdin string
		args  []string
	}{
		{"missing", "", []string{"auth", "set"}},
		{"conflict", "stdin-canary\n", []string{"auth", "set", "arg-canary", "--stdin"}},
		{"empty stdin", "\n", []string{"auth", "set", "--stdin"}},
		{"whitespace stdin", "  \n", []string{"auth", "set", "--stdin"}},
		{"whitespace positional", "", []string{"auth", "set", "   "}},
		{"multiple positional", "", []string{"auth", "set", "one", "two"}},
		{"oversized stdin", strings.Repeat("a", maxSecretBytes+1), []string{"auth", "set", "--stdin"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := runSecretCLI(t, tc.stdin, tc.args...)
			var usage *UsageError
			if !errors.As(err, &usage) {
				t.Fatalf("error = %v, want usage error", err)
			}
			for _, canary := range []string{"stdin-canary", "arg-canary", "positional-token"} {
				if strings.Contains(err.Error(), canary) {
					t.Fatal("secret leaked in error")
				}
			}
			cfg, err := config.Load()
			if err != nil {
				t.Fatal(err)
			}
			if cfg.AccessToken != "positional-token" {
				t.Fatal("failed auth set changed stored token")
			}
		})
	}
}

func TestPasswordFileRejectsOversized(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "huge")
	if err := os.WriteFile(path, bytes.Repeat([]byte("a"), maxSecretBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	secretTestConfig(t, "saved-secret")
	_, err := runSecretCLI(t, "", "connect", "123456789", "--password-file", path)
	var usage *UsageError
	if !errors.As(err, &usage) {
		t.Fatalf("oversized password file error = %v, want usage error", err)
	}
}
