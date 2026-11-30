package cli

import (
	"strings"
	"testing"

	"github.com/4nkitd/rustdesk-cli/internal/hbb"

	"github.com/spf13/cobra"
)

// Column widths were measured in bytes, so any name or tag outside ASCII
// shifted every column to its right. Peer hostnames are not ASCII-only.
func TestFprintAlignedUsesRuneWidth(t *testing.T) {
	var buf strings.Builder
	fprintAligned(&buf, [][]string{
		{"ID", "NAME", "ONLINE"},
		{"991122334", "munchen-pc", "yes"},
		{"991122335", "münchen-pc", "no"},
		{"991122336", "plain", "yes"},
	})

	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("got %d lines, want 4:\n%s", len(lines), buf.String())
	}

	// "munchen-pc" and "münchen-pc" are the same number of runes, so the
	// final column must start at the same offset on both rows.
	offsets := make([]int, 0, 2)
	for _, line := range lines[1:3] {
		idx := strings.LastIndex(line, " ")
		offsets = append(offsets, len([]rune(line[:idx])))
	}
	if offsets[0] != offsets[1] {
		t.Errorf("ASCII and non-ASCII rows misalign: %v\n%s", offsets, buf.String())
	}

	for i, line := range lines {
		if strings.HasSuffix(line, " ") {
			t.Errorf("line %d has trailing whitespace: %q", i, line)
		}
	}
}

// printAligned indexed the width slice with the current row's column count
// while sizing it from the header, so any longer row panicked.
func TestFprintAlignedToleratesRaggedRows(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("ragged rows panicked: %v", r)
		}
	}()

	var buf strings.Builder
	fprintAligned(&buf, [][]string{
		{"A", "B"},
		{"aa", "bb", "cc"},
		{"a"},
		{},
	})
	got := buf.String()
	want := "A   B\naa  bb  cc\na\n\n"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestFprintAlignedEmpty(t *testing.T) {
	var buf strings.Builder
	fprintAligned(&buf, nil)
	fprintAligned(&buf, [][]string{})
	if buf.String() != "" {
		t.Errorf("got %q, want empty", buf.String())
	}
}

func TestFprintAlignedSingleColumn(t *testing.T) {
	var buf strings.Builder
	fprintAligned(&buf, [][]string{{"NAME"}, {"a"}, {"longer"}})
	if got, want := buf.String(), "NAME\na\nlonger\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func newCapturingCmd(t *testing.T, jsonOut bool) (*cobra.Command, *strings.Builder) {
	t.Helper()
	cmd := &cobra.Command{Use: "devices"}
	cmd.Flags().Bool("json", jsonOut, "")
	buf := &strings.Builder{}
	cmd.SetOut(buf)
	return cmd, buf
}

// printDevices wrote straight to os.Stdout, which made it both untestable and
// inconsistent with the other commands.
func TestPrintDevicesWritesToCommandOutput(t *testing.T) {
	devs := []hbb.Device{
		{ID: "991122334", Name: "lab", Tags: []string{"prod", "eu"}, Online: true, Platform: "Linux", Source: "local"},
		{ID: "991122335", Name: "münchen", Online: false, Source: "local"},
	}

	cmd, buf := newCapturingCmd(t, false)
	printDevices(cmd, devs)
	out := buf.String()
	for _, want := range []string{"ID", "991122334", "prod,eu", "yes", "991122335", "münchen", "no"} {
		if !strings.Contains(out, want) {
			t.Errorf("table output missing %q:\n%s", want, out)
		}
	}

	jsonCmd, jsonBuf := newCapturingCmd(t, true)
	printDevices(jsonCmd, devs)
	js := jsonBuf.String()
	if !strings.Contains(js, `"version":1`) || !strings.Contains(js, `"id":"991122334"`) {
		t.Errorf("unexpected JSON output: %s", js)
	}
	if !strings.Contains(js, `"tags":[]`) {
		t.Errorf("nil tags must serialise as an empty array, got: %s", js)
	}
}

func TestMatchQuery(t *testing.T) {
	d := hbb.Device{ID: "991122334", Name: "Lab-Server", Tags: []string{"Prod", "EU-West"}}
	for _, q := range []string{"9911", "991122334", "lab", "LAB", "server", "prod", "eu-west", "eu"} {
		if !matchQuery(d, strings.ToLower(q)) {
			t.Errorf("matchQuery(%q) = false, want true", q)
		}
	}
	for _, q := range []string{"zzz", "staging", "88"} {
		if matchQuery(d, strings.ToLower(q)) {
			t.Errorf("matchQuery(%q) = true, want false", q)
		}
	}
}

// --tag matches a whole tag rather than a substring, but folds case: README
// documents refs as matching a "case-insensitive name substring or tag", and
// ResolveRef folds case, so an exact-case filter hid devices the operational
// commands would happily act on.
func TestHasTagString(t *testing.T) {
	tags := []string{"prod", "eu-west"}
	for _, tag := range []string{"prod", "Prod", "PROD", "EU-West"} {
		if !hasTagString(tags, tag) {
			t.Errorf("hasTagString(%q) = false, want true", tag)
		}
	}
	for _, tag := range []string{"pro", "prodx", "", "west"} {
		if hasTagString(tags, tag) {
			t.Errorf("hasTagString(%q) = true, want false", tag)
		}
	}
	if hasTagString(nil, "prod") {
		t.Error("nil tags matched")
	}
}
