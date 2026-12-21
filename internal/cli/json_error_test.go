package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func decodeErrorJSON(t *testing.T, data []byte) errorJSON {
	t.Helper()
	var got errorJSON
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("invalid JSON %q: %v", string(data), err)
	}
	return got
}

func TestEmitJSONErrorWritesStructuredObject(t *testing.T) {
	cmd := &cobra.Command{}
	cmd.Flags().Bool("json", true, "")
	var out bytes.Buffer
	cmd.SetOut(&out)
	original := errors.New("boom")
	returned := emitJSONError(cmd, original)
	if !errors.Is(returned, original) {
		t.Fatalf("returned error = %v, want original", returned)
	}
	got := decodeErrorJSON(t, out.Bytes())
	if got.Version != 1 || got.Success || got.Error != "boom" {
		t.Fatalf("error JSON = %+v", got)
	}
}

func TestEmitJSONErrorSkippedWithoutFlagOrForSilentExit(t *testing.T) {
	cmd := &cobra.Command{}
	cmd.Flags().Bool("json", false, "")
	var out bytes.Buffer
	cmd.SetOut(&out)
	if err := emitJSONError(cmd, errors.New("boom")); err == nil || out.Len() != 0 {
		t.Fatalf("non-JSON error changed: err=%v out=%q", err, out.String())
	}

	cmd.Flags().Set("json", "true")
	silent := &SilentExitError{Code: 1}
	if err := emitJSONError(cmd, silent); err != silent || out.Len() != 0 {
		t.Fatalf("silent exit wrote output: err=%v out=%q", err, out.String())
	}
}

func newIsolatedRoot(t *testing.T, args []string, out *bytes.Buffer) *cobra.Command {
	t.Helper()
	home := t.TempDir()
	for _, key := range []string{"RDC_PASSWORD", "RDC_SERVER", "RDC_KEY", "RDC_TOKEN", "RDC_CONFIG"} {
		t.Setenv(key, "")
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("RDC_CONFIG", filepath.Join(home, "config.toml"))
	root := NewRootCmd()
	root.SilenceUsage = true
	root.SilenceErrors = true
	root.SetOut(out)
	root.SetErr(&bytes.Buffer{})
	root.SetArgs(args)
	return root
}

func TestCommandsEmitJSONErrors(t *testing.T) {
	t.Run("devices_broken_config", func(t *testing.T) {
		var out bytes.Buffer
		root := newIsolatedRoot(t, []string{"devices", "--json"}, &out)
		dir := t.TempDir()
		configPath := filepath.Join(dir, "config.toml")
		if err := os.Mkdir(configPath, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("RDC_CONFIG", configPath)
		err := root.Execute()
		if err == nil || !strings.HasPrefix(err.Error(), "devices: ") {
			t.Fatalf("error = %v, want devices-prefixed error", err)
		}
		got := decodeErrorJSON(t, out.Bytes())
		if got.Version != 1 || got.Success || !strings.Contains(got.Error, "devices: ") {
			t.Fatalf("error JSON = %+v", got)
		}
	})

	t.Run("devices_search_usage", func(t *testing.T) {
		var out bytes.Buffer
		root := newIsolatedRoot(t, []string{"devices", "search", "--json"}, &out)
		err := root.Execute()
		var usage *UsageError
		if !errors.As(err, &usage) {
			t.Fatalf("error = %v, want usage error", err)
		}
		got := decodeErrorJSON(t, out.Bytes())
		if got.Version != 1 || got.Success || got.Error == "" {
			t.Fatalf("error JSON = %+v", got)
		}
	})

	t.Run("ping_usage", func(t *testing.T) {
		var out bytes.Buffer
		root := newIsolatedRoot(t, []string{"ping", "   ", "--json"}, &out)
		err := root.Execute()
		var usage *UsageError
		if !errors.As(err, &usage) {
			t.Fatalf("error = %v, want usage error", err)
		}
		got := decodeErrorJSON(t, out.Bytes())
		if got.Version != 1 || got.Success || got.Error == "" {
			t.Fatalf("error JSON = %+v", got)
		}
	})

	t.Run("screenshot_usage", func(t *testing.T) {
		var out bytes.Buffer
		root := newIsolatedRoot(t, []string{"screenshot", "--json"}, &out)
		err := root.Execute()
		var usage *UsageError
		if !errors.As(err, &usage) {
			t.Fatalf("error = %v, want usage error", err)
		}
		got := decodeErrorJSON(t, out.Bytes())
		if got.Version != 1 || got.Success || !strings.Contains(got.Error, "requires --output") {
			t.Fatalf("error JSON = %+v", got)
		}
	})

	t.Run("clipboard_usage", func(t *testing.T) {
		var out bytes.Buffer
		root := newIsolatedRoot(t, []string{"clipboard", "get", "--json"}, &out)
		err := root.Execute()
		var usage *UsageError
		if !errors.As(err, &usage) {
			t.Fatalf("error = %v, want usage error", err)
		}
		got := decodeErrorJSON(t, out.Bytes())
		if got.Version != 1 || got.Success || got.Error == "" {
			t.Fatalf("error JSON = %+v", got)
		}
	})

	t.Run("cp_usage", func(t *testing.T) {
		var out bytes.Buffer
		root := newIsolatedRoot(t, []string{"cp", "--json", "-d", "up", "123456789", "src", "dst"}, &out)
		err := root.Execute()
		var usage *UsageError
		if !errors.As(err, &usage) {
			t.Fatalf("error = %v, want usage error", err)
		}
		got := decodeErrorJSON(t, out.Bytes())
		if got.Version != 1 || got.Success || !strings.Contains(got.Error, "overwrite") {
			t.Fatalf("error JSON = %+v", got)
		}
	})
}
