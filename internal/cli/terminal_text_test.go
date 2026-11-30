package cli

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"github.com/4nkitd/rustdesk-cli/internal/config"
)

const hostileCell = "\x1b]0;owned\x07evil\x1b[2J"

func requirePrintable(t *testing.T, what, out string) {
	t.Helper()
	if strings.IndexFunc(strings.ReplaceAll(out, "\n", ""), unicode.IsControl) >= 0 {
		t.Errorf("%s carries control characters: %q", what, out)
	}
}

// ls prints peer file names and devices prints address-book names, tags and
// platforms from the API server. Text tables reach the operator's terminal,
// so a cell must not be able to retitle or clear it. --json is escaped by the
// encoder and keeps the exact values.
func TestTablesReplaceControlCharacters(t *testing.T) {
	var raw, clean bytes.Buffer
	if err := fprintAligned(&raw, [][]string{{"NAME", "TYPE"}, {hostileCell, "file"}, {"ok", "dir"}}); err != nil {
		t.Fatal(err)
	}
	requirePrintable(t, "table", raw.String())
	if err := fprintAligned(&clean, [][]string{{"NAME", "TYPE"}, {"\uFFFD]0;owned\uFFFDevil\uFFFD[2J", "file"}, {"ok", "dir"}}); err != nil {
		t.Fatal(err)
	}
	if raw.String() != clean.String() {
		t.Errorf("columns were measured before replacing:\n got %q\nwant %q", raw.String(), clean.String())
	}
}

func TestTagListingReplacesControlCharacters(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RDC_CONFIG", filepath.Join(dir, "config.toml"))
	t.Setenv("HOME", dir)
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg.AddTag("123456789", hostileCell)
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"tag", "ls"}, {"tag", "ls", "123456789"}} {
		var out bytes.Buffer
		root := NewRootCmd()
		root.SetOut(&out)
		root.SetErr(io.Discard)
		root.SetArgs(args)
		if err := root.Execute(); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		requirePrintable(t, strings.Join(args, " "), out.String())
		if !strings.Contains(out.String(), "\uFFFDevil") {
			t.Errorf("%v lost the printable tag text: %q", args, out.String())
		}
	}
}

// devices leaves PLATFORM and LAST_SEEN empty for local entries, so padding
// stopped at the last cell still left the ONLINE column's padding behind.
func TestTableRowsHaveNoTrailingSpaces(t *testing.T) {
	var buf bytes.Buffer
	rows := [][]string{
		{"ID", "NAME", "ONLINE", "PLATFORM", "LAST_SEEN"},
		{"123456789", "lab", "yes", "", ""},
		{"1", "", "", "", ""},
		{"42", "", "no", "Linux", ""},
	}
	if err := fprintAligned(&buf, rows); err != nil {
		t.Fatal(err)
	}
	want := "ID         NAME  ONLINE  PLATFORM  LAST_SEEN\n" +
		"123456789  lab   yes\n" +
		"1\n" +
		"42               no      Linux\n"
	if buf.String() != want {
		t.Fatalf("table:\n got %q\nwant %q", buf.String(), want)
	}
}

// Deleting control characters made different remote names print the same, so
// a follow-up cp, rm or rename could target the wrong file. Each one becomes a
// visible U+FFFD instead, which also keeps one rune per character for width.
func TestTablesKeepDistinctNamesDistinct(t *testing.T) {
	var buf bytes.Buffer
	if err := fprintAligned(&buf, [][]string{{"NAME"}, {"ab"}, {"a\tb"}, {"x\ny"}, {"\a"}}); err != nil {
		t.Fatal(err)
	}
	want := "NAME\nab\na\uFFFDb\nx\uFFFDy\n\uFFFD\n"
	if buf.String() != want {
		t.Errorf("table:\n got %q\nwant %q", buf.String(), want)
	}
}

// A stored tag can still carry control characters from an older build or a
// hand edit. The hint must name it so that the suggested command removes it.
func TestTagRemoveHintNamesStoredSpelling(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RDC_CONFIG", filepath.Join(dir, "config.toml"))
	t.Setenv("HOME", dir)
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg.AddTag("777", "a\tb")
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	root := NewRootCmd()
	root.SetOut(&out)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"tag", "rm", "777", "A\tB"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if want := "no tag \"A\\tB\" on 777; it has \"a\\tb\"\n"; out.String() != want {
		t.Errorf("output = %q, want %q", out.String(), want)
	}
	requirePrintable(t, "tag rm hint", out.String())
}
