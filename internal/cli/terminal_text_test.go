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
func TestTablesStripControlCharacters(t *testing.T) {
	var raw, clean bytes.Buffer
	if err := fprintAligned(&raw, [][]string{{"NAME", "TYPE"}, {hostileCell, "file"}, {"ok", "dir"}}); err != nil {
		t.Fatal(err)
	}
	requirePrintable(t, "table", raw.String())
	if err := fprintAligned(&clean, [][]string{{"NAME", "TYPE"}, {"]0;ownedevil[2J", "file"}, {"ok", "dir"}}); err != nil {
		t.Fatal(err)
	}
	if raw.String() != clean.String() {
		t.Errorf("columns were measured before stripping:\n got %q\nwant %q", raw.String(), clean.String())
	}
}

func TestTagListingStripsControlCharacters(t *testing.T) {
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
		if !strings.Contains(out.String(), "evil") {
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
