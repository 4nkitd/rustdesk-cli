package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// Peer metadata comes from RustDesk's own TOML files, where '#' is only a
// comment introducer outside a quoted string. Truncating inside the quotes
// leaves a stray delimiter in the imported peer name and tag.
func TestParseTOMLStringKeepsHashInsideQuotes(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`"web#1"`, "web#1"},
		{`'web#1'`, "web#1"},
		{`"lab, rack2"`, "lab, rack2"},
		{`"trailing#"`, "trailing#"},
		{`"#leading"`, "#leading"},
		{`"a#b#c"`, "a#b#c"},
		{`"plain"`, "plain"},
		{`'plain'`, "plain"},
		{`""`, ""},
		{`"quoted" # trailing comment`, "quoted"},
		{`bare`, "bare"},
		{`bare # comment`, "bare"},
		{`  spaced  `, "spaced"},
		{`"unterminated`, `"unterminated`},
	} {
		if got := parseTOMLString(tc.in); got != tc.want {
			t.Errorf("parseTOMLString(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestImportGUIPreservesHashInPeerMetadata(t *testing.T) {
	src := t.TempDir()
	peer := `password = [104, 105]

[info]
username = "ops#team"
hostname = "web#1"
platform = "Linux"
`
	if err := os.WriteFile(filepath.Join(src, "991122334.toml"), []byte(peer), 0o600); err != nil {
		t.Fatal(err)
	}

	id, password, name, info, err := parsePeerFile(filepath.Join(src, "991122334.toml"))
	if err != nil {
		t.Fatalf("parsePeerFile: %v", err)
	}
	if id != "991122334" {
		t.Errorf("id = %q", id)
	}
	if password != "hi" {
		t.Errorf("password = %q, want %q", password, "hi")
	}
	if want := "ops#team-web#1"; name != want {
		t.Errorf("name = %q, want %q", name, want)
	}
	if got, want := info["hostname"], "web#1"; got != want {
		t.Errorf("hostname = %q, want %q", got, want)
	}
	if got, want := info["username"], "ops#team"; got != want {
		t.Errorf("username = %q, want %q", got, want)
	}
	if got, want := info["platform"], "Linux"; got != want {
		t.Errorf("platform = %q, want %q", got, want)
	}
}
