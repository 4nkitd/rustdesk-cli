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
	"github.com/4nkitd/rustdesk-cli/internal/hbb"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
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

// info and doctor print their whole report in text mode too; losing it is a
// failure, the same as for the JSON form.
func TestDiagnosticsTextReportsLostOutput(t *testing.T) {
	cmd := &cobra.Command{}
	cmd.Flags().Bool("json", false, "")
	cmd.SetOut(failingWriter{})
	if err := writeDiagnostics(cmd, hbb.Diagnostics{Version: 1, OK: true, Stage: "complete", Transport: "relay"}); err == nil {
		t.Fatal("diagnostic report was lost but no error was returned")
	}
}

// With nothing to list there is nothing to lose, so a broken stdout must not
// turn an empty listing into a failure.
func TestEmptyTagListingWritesNothing(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RDC_CONFIG", filepath.Join(dir, "config.toml"))
	t.Setenv("HOME", dir)
	root := NewRootCmd()
	root.SetOut(failingWriter{})
	root.SetErr(io.Discard)
	root.SetArgs([]string{"tag", "ls"})
	if err := root.Execute(); err != nil {
		t.Fatalf("empty tag listing failed: %v", err)
	}
}

// Every other failure of these commands names the command; a write failure
// should too, so the operator can tell which step of a script failed.
func TestLostOutputErrorsNameTheCommand(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RDC_CONFIG", filepath.Join(dir, "config.toml"))
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg.AddTag("123456789", "prod")
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args   []string
		prefix string
	}{
		{[]string{"tag", "ls"}, "tag ls: "},
		{[]string{"tag", "ls", "123456789"}, "tag ls: "},
	} {
		root := NewRootCmd()
		root.SetOut(failingWriter{})
		root.SetErr(io.Discard)
		root.SetArgs(tc.args)
		if err := root.Execute(); err == nil || !strings.HasPrefix(err.Error(), tc.prefix) {
			t.Errorf("%v: error = %v, want prefix %q", tc.args, err, tc.prefix)
		}
	}
	cmd := &cobra.Command{}
	cmd.Flags().Bool("json", false, "")
	cmd.SetOut(failingWriter{})
	if err := writePing(cmd, "123456789", true, time.Millisecond); err == nil || !strings.HasPrefix(err.Error(), "ping: ") {
		t.Errorf("ping: error = %v, want prefix %q", err, "ping: ")
	}
}

// When the report cannot be written and the probe also failed, the probe's
// failure is the result: it must still reach stderr and keep its exit status.
// Returning only the write error turned an unresolvable target (exit 2) into
// exit 1 with no word about the target.
func TestDiagnosticsLostOutputKeepsTheFailure(t *testing.T) {
	de := &hbb.DiagnosticError{Stage: "connect", Code: "timeout", Message: "peer did not answer"}
	for _, json := range []bool{false, true} {
		cmd := &cobra.Command{Use: "doctor"}
		cmd.Flags().Bool("json", json, "")
		cmd.SetOut(failingWriter{})
		err := writeDiagnostics(cmd, hbb.Diagnostics{Version: 1, Stage: de.Stage, Transport: "relay", Error: de})
		var got *hbb.DiagnosticError
		if !errors.As(err, &got) || got != de {
			t.Errorf("json=%v: error %v does not carry the probe failure", json, err)
		}
		if err == nil || !strings.Contains(err.Error(), "peer did not answer") || !strings.Contains(err.Error(), "doctor") || !strings.Contains(err.Error(), "no space left on device") {
			t.Errorf("json=%v: error = %v, want the failure, the command and the write error", json, err)
		}
	}
	for _, args := range [][]string{
		{"info", "no-such-machine-reference"},
		{"doctor", "--json", "no-such-machine-reference"},
		{"-c", "123456789", "info", "extra"},
	} {
		dir := t.TempDir()
		t.Setenv("RDC_CONFIG", filepath.Join(dir, "config.toml"))
		t.Setenv("HOME", dir)
		t.Setenv("XDG_CONFIG_HOME", dir)
		root := NewRootCmd()
		root.SetOut(failingWriter{})
		root.SetErr(io.Discard)
		root.SetArgs(args)
		err := root.Execute()
		var usage *UsageError
		if !errors.As(err, &usage) || !strings.Contains(err.Error(), "could not resolve one peer target") || !strings.Contains(err.Error(), "no space left on device") {
			t.Errorf("%v: error = %v (%T), want a usage error naming the target and the write failure", args, err, err)
		}
	}
}

func TestLsReportsLostOutput(t *testing.T) {
	dir := &pb.FileDirectory{Path: "/r", Entries: []*pb.FileEntry{{Name: "a", Size: 1}}}
	for _, json := range []bool{false, true} {
		cmd := &cobra.Command{}
		cmd.Flags().Bool("json", json, "")
		cmd.SetOut(failingWriter{})
		if err := writeLs(cmd, dir); err == nil || !strings.HasPrefix(err.Error(), "ls: ") {
			t.Errorf("json=%v: error = %v, want a failure prefixed %q", json, err, "ls: ")
		}
	}
}
