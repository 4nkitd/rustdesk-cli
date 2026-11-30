package config

import (
	"maps"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// Save writes a value and Load parses it back. Anything that survives one
// round trip must survive every later one, because each save rewrites whatever
// the previous load produced: a value that drifts corrupts itself on disk.
func TestConfigValueRoundTrip(t *testing.T) {
	values := []string{
		"", "plain", "with space", `with "quotes"`, `back\slash`,
		"hash#inside", "comma,inside", "bracket]inside", "equals=inside",
		"tab\tinside", "newline\ninside", "carriage\rreturn", "crlf\r\ninside",
		"trailing\r", "\rleading", "\x00nul", "\x7f", "\x1b[31m",
		"unicode-é-漢字-🙂", "  padded  ", "[section]", `" = "`,
		"base64_MTkyLjE2OC4xLjU6MjExMTg=", "a = b", "x]=[y", `"=`, "#lead",
		strings.Repeat("a", 4096),
	}
	for _, seed := range []int64{1, 2, 3} {
		r := rand.New(rand.NewSource(seed))
		b := make([]rune, 32)
		for i := range b {
			b[i] = rune(r.Intn(0x2000))
		}
		values = append(values, string(b))
	}

	for _, value := range values {
		t.Run(strings.ToValidUTF8(strings.NewReplacer("\n", "\\n", "\r", "\\r", "\x00", "\\0").Replace(value), "?"), func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("RDC_CONFIG", filepath.Join(dir, "config.toml"))

			// The value is stored in every field and is also used as a peer ID and
			// a tag ID. import-gui stores RustDesk's base64_ peer file names as
			// IDs, and their padding is "=".
			first := &Config{
				Server: value, Key: value, AccessToken: value,
				APIServer: value, APIUsername: value, APIPassword: value,
				Peers: map[string]Peer{"123456789": {Password: value, Name: value}, value: {Password: "by-id", Name: "by-id"}},
				Tags:  map[string][]string{"123456789": {value, "plain"}, value: {"by-id"}},
			}
			if err := first.Save(); err != nil {
				t.Fatalf("save: %v", err)
			}
			raw, err := os.ReadFile(filepath.Join(dir, "config.toml"))
			if err != nil {
				t.Fatal(err)
			}
			second, err := Load()
			if err != nil {
				t.Fatalf("load: %v\nfile:\n%s", err, raw)
			}
			check := func(field, got, want string) {
				if got != want {
					t.Errorf("%s = %q, want %q\nfile:\n%s", field, got, want, raw)
				}
			}
			check("server", second.Server, value)
			check("key", second.Key, value)
			check("access_token", second.AccessToken, value)
			check("api_server", second.APIServer, value)
			check("api_username", second.APIUsername, value)
			check("api_password", second.APIPassword, value)
			check("peer password", second.Peers["123456789"].Password, value)
			check("peer name", second.Peers["123456789"].Name, value)
			check("password under value as ID", second.Peers[value].Password, "by-id")
			check("name under value as ID", second.Peers[value].Name, "by-id")
			if len(second.Peers) != 2 {
				t.Errorf("peers = %q, want exactly the two stored IDs\nfile:\n%s", slices.Sorted(maps.Keys(second.Peers)), raw)
			}
			wantTags := []string{value, "plain"}
			sort.Strings(wantTags)
			if got := second.Tags["123456789"]; !slices.Equal(got, wantTags) {
				t.Errorf("tags = %q, want %q\nfile:\n%s", got, wantTags, raw)
			}
			if got := second.Tags[value]; !slices.Equal(got, []string{"by-id"}) {
				t.Errorf("tags under value as ID = %q, want [by-id]\nfile:\n%s", got, raw)
			}
			if len(second.Tags) != 2 {
				t.Errorf("tag IDs = %q, want exactly the two stored IDs\nfile:\n%s", slices.Sorted(maps.Keys(second.Tags)), raw)
			}
		})
	}
}
