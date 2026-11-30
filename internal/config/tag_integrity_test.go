package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func newTestConfig() *Config {
	return &Config{Peers: map[string]Peer{}, Tags: map[string][]string{}}
}

// RemoveTag must not reuse the backing array of the stored slice: callers hold
// slices handed out by TagsFor and List, and in-place compaction rewrites them.
func TestRemoveTagDoesNotMutateHandedOutSlice(t *testing.T) {
	c := newTestConfig()
	c.AddTag("p1", "alpha")
	c.AddTag("p1", "beta")
	c.AddTag("p1", "gamma")

	held := c.TagsFor("p1")
	before := append([]string(nil), held...)

	c.RemoveTag("p1", "beta")

	if !reflect.DeepEqual(held, before) {
		t.Fatalf("previously returned slice mutated: got %v, want %v", held, before)
	}
	if got, want := c.TagsFor("p1"), []string{"alpha", "gamma"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("stored tags = %v, want %v", got, want)
	}
}

func TestTagsForReturnsIndependentSlice(t *testing.T) {
	c := newTestConfig()
	c.AddTag("p1", "alpha")

	got := c.TagsFor("p1")
	got[0] = "clobbered"

	if stored := c.TagsFor("p1"); stored[0] != "alpha" {
		t.Fatalf("mutating the returned slice changed stored state: %v", stored)
	}
}

func TestRemoveTagLastTagDeletesEntry(t *testing.T) {
	c := newTestConfig()
	c.AddTag("p1", "only")
	c.RemoveTag("p1", "only")
	if _, ok := c.Tags["p1"]; ok {
		t.Fatalf("expected empty tag entry to be deleted, got %v", c.Tags)
	}
}

func TestRemoveTagUnknownIsNoop(t *testing.T) {
	c := newTestConfig()
	c.AddTag("p1", "alpha")
	c.RemoveTag("p1", "missing")
	if got, want := c.TagsFor("p1"), []string{"alpha"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("tags = %v, want %v", got, want)
	}
}

// Tags and names must survive a Save/Load round-trip verbatim. The TOML-ish
// writer escapes these values, so the reader must not treat '#' or ',' inside a
// quoted string as a comment or separator.
func TestConfigRoundTripPreservesAwkwardValues(t *testing.T) {
	awkward := []string{
		"plain",
		"has#hash",
		"has,comma",
		"has space",
		`has"quote`,
		`has\backslash`,
		"has\ttab",
		"#leading-hash",
		"trailing#",
		"a#b,c#d",
		"[bracketed]",
		"]close",
	}

	dir := t.TempDir()
	t.Setenv("RDC_CONFIG", filepath.Join(dir, "config.toml"))

	out := newTestConfig()
	out.Server = "rs.example.com:21116"
	out.APIPassword = "pw#with,punct"
	for _, v := range awkward {
		out.AddTag("991122334", v)
	}
	out.Peers["991122334"] = Peer{Name: "lab#1, rack 2", Password: `p@ss"word#x`}
	if err := out.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	in, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	wantTags := append([]string(nil), awkward...)
	sortStrings(wantTags)
	if got := in.TagsFor("991122334"); !reflect.DeepEqual(got, wantTags) {
		raw, _ := os.ReadFile(Path())
		t.Fatalf("tags round-trip mismatch:\n got %q\nwant %q\nfile:\n%s", got, wantTags, raw)
	}
	if got, want := in.PasswordForPeer("991122334"), `p@ss"word#x`; got != want {
		t.Errorf("peer password = %q, want %q", got, want)
	}
	if got, want := in.Peers["991122334"].Name, "lab#1, rack 2"; got != want {
		t.Errorf("peer name = %q, want %q", got, want)
	}
	if got, want := in.APIPassword, "pw#with,punct"; got != want {
		t.Errorf("api password = %q, want %q", got, want)
	}
	if got, want := in.Server, "rs.example.com:21116"; got != want {
		t.Errorf("server = %q, want %q", got, want)
	}
}

// Unquoted comments outside of string values must still be stripped.
func TestParseStripsCommentsOutsideQuotes(t *testing.T) {
	c := newTestConfig()
	data := []byte(`server = "rs.example.com" # inline comment
# whole line comment
[tags]
"991122334" = ["alpha", "beta"] # trailing comment
`)
	if err := c.parse(data); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got, want := c.Server, "rs.example.com"; got != want {
		t.Errorf("server = %q, want %q", got, want)
	}
	if got, want := c.TagsFor("991122334"), []string{"alpha", "beta"}; !reflect.DeepEqual(got, want) {
		t.Errorf("tags = %v, want %v", got, want)
	}
}

func TestParseRejectsUnterminatedTagString(t *testing.T) {
	c := newTestConfig()
	err := c.parse([]byte("[tags]\n\"991122334\" = [\"alpha]\n"))
	if err == nil {
		t.Fatalf("expected error for unterminated quoted tag, got tags %v", c.Tags)
	}
}

// The writer always quotes, and README documents the quoted form, so malformed
// arrays are rejected rather than silently salvaged into garbage tags.
func TestParseRejectsMalformedTagArrays(t *testing.T) {
	for _, body := range []string{
		`["windows", prod]`,
		`[windows]`,
		`[1, 2]`,
		`["a" "b"]`,
		`[,"a"]`,
		`["a",,"b"]`,
		`["a"`,
		`[`,
		`["a`,
		`["`,
		`not-an-array`,
	} {
		c := newTestConfig()
		err := c.parse([]byte("[tags]\n\"991122334\" = " + body + "\n"))
		if err == nil {
			t.Errorf("accepted malformed array %s -> %v", body, c.Tags)
		}
	}
}

func TestParseAcceptsWellFormedTagArrays(t *testing.T) {
	for _, tc := range []struct {
		body string
		want []string
	}{
		{`[]`, nil},
		{`[ ]`, nil},
		{"[\t]", nil},
		{`["a"]`, []string{"a"}},
		{`["a",]`, []string{"a"}},
		{`[ "a" , "b" ]`, []string{"a", "b"}},
		{`["a\"b"]`, []string{`a"b`}},
		{`["a\\"]`, []string{`a\`}},
		{`["a]b"]`, []string{"a]b"}},
		{`["a#b,c"]`, []string{"a#b,c"}},
		{`["a"] # it's a "comment"`, []string{"a"}},
		{`["ünïcödé", "日本語"]`, []string{"ünïcödé", "日本語"}},
	} {
		c := newTestConfig()
		if err := c.parse([]byte("[tags]\n\"991122334\" = " + tc.body + "\n")); err != nil {
			t.Errorf("rejected %s: %v", tc.body, err)
			continue
		}
		if got := c.Tags["991122334"]; !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s -> %v, want %v", tc.body, got, tc.want)
		}
	}
}

// AddTag sorted the stored slice in place, which reorders any slice a caller
// already holds whenever the append reuses the backing array.
func TestAddTagDoesNotMutateHandedOutSlice(t *testing.T) {
	c := newTestConfig()
	c.Tags["p1"] = make([]string, 2, 8)
	c.Tags["p1"][0] = "beta"
	c.Tags["p1"][1] = "gamma"

	held := c.Tags["p1"]
	before := append([]string(nil), held...)

	c.AddTag("p1", "alpha")

	if !reflect.DeepEqual(held, before) {
		t.Fatalf("previously held slice mutated: got %v, want %v", held, before)
	}
	if got, want := c.TagsFor("p1"), []string{"alpha", "beta", "gamma"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("stored tags = %v, want %v", got, want)
	}
}

// An entry that exists but is empty, which a hand-written `"id" = []` produces,
// must still be removable: it otherwise lists forever as a nameless device.
func TestRemoveTagDeletesExistingEmptyEntry(t *testing.T) {
	c := newTestConfig()
	if err := c.parse([]byte("[tags]\n\"991122334\" = []\n")); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Tags["991122334"]; !ok {
		t.Skip("empty array no longer creates an entry")
	}
	c.RemoveTag("991122334", "anything")
	if _, ok := c.Tags["991122334"]; ok {
		t.Fatalf("empty tag entry survived removal: %v", c.Tags)
	}
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
