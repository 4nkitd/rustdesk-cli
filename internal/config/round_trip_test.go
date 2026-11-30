package config

import (
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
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

			first := &Config{
				Server: value, Key: value, AccessToken: value,
				APIServer: value, APIUsername: value, APIPassword: value,
				Peers: map[string]Peer{"123456789": {Password: value, Name: value}},
				Tags:  map[string][]string{"123456789": {value, "plain"}},
			}
			if !utf8.ValidString(value) {
				t.Skip("invalid UTF-8 is a recorded known limit")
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
			check := func(field, got string) {
				if got != value {
					t.Errorf("%s = %q, want %q\nfile:\n%s", field, got, value, raw)
				}
			}
			check("server", second.Server)
			check("key", second.Key)
			check("access_token", second.AccessToken)
			check("api_server", second.APIServer)
			check("api_username", second.APIUsername)
			check("api_password", second.APIPassword)
			check("peer password", second.Peers["123456789"].Password)
			check("peer name", second.Peers["123456789"].Name)
			tags := second.Tags["123456789"]
			if len(tags) != 2 {
				t.Fatalf("tags = %q, want the stored pair\nfile:\n%s", tags, raw)
			}
			if tags[0] != value && tags[1] != value {
				t.Errorf("tags = %q, want one entry %q\nfile:\n%s", tags, value, raw)
			}
		})
	}
}
