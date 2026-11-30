package cli

import (
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/4nkitd/rustdesk-cli/internal/config"
)

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("no space left on device") }

// For a listing, stdout is the result. If it cannot be written, for example to
// a full disk or a closed descriptor, the command failed and must not exit 0:
// `rdcli devices --json > devices.json && use devices.json` would otherwise go
// on with an empty or truncated file.
func TestListingCommandsReportLostOutput(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RDC_CONFIG", filepath.Join(dir, "config.toml"))
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("RDC_SERVER", "127.0.0.1:1")
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg.AddTag("123456789", "prod")
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"tag", "ls"},
		{"tag", "ls", "--json"},
		{"tag", "ls", "123456789"},
		{"tag", "ls", "123456789", "--json"},
	} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			root := NewRootCmd()
			root.SetOut(failingWriter{})
			root.SetErr(io.Discard)
			root.SetArgs(args)
			if err := root.Execute(); err == nil {
				t.Fatal("exit 0 although the listing was never written")
			}
		})
	}

	cfg.RemoveTag("123456789", "prod")
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	// An empty device list needs no online check, so this runs offline.
	for _, args := range [][]string{
		{"devices"},
		{"devices", "--json"},
		{"devices", "search", "x"},
		{"devices", "search", "x", "--json"},
	} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			root := NewRootCmd()
			root.SetOut(failingWriter{})
			root.SetErr(io.Discard)
			root.SetArgs(args)
			if err := root.Execute(); err == nil {
				t.Fatal("exit 0 although the listing was never written")
			}
		})
	}
}

func TestPingReportsLostOutput(t *testing.T) {
	for _, json := range []bool{false, true} {
		cmd := &cobra.Command{}
		cmd.Flags().Bool("json", json, "")
		cmd.SetOut(failingWriter{})
		if err := writePing(cmd, "123456789", true, 12*time.Millisecond); err == nil {
			t.Errorf("json=%v: ping result was lost but no error was returned", json)
		}
	}
}

func TestAlignedTableReportsLostOutput(t *testing.T) {
	if err := fprintAligned(failingWriter{}, [][]string{{"NAME"}, {"a"}}); err == nil {
		t.Fatal("table was lost but no error was returned")
	}
}
