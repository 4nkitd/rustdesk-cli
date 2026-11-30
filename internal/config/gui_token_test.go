package config

import (
	"os"
	"path/filepath"
	"testing"
)

// The desktop app's [options] table is an open key space. Matching on a key
// prefix lets an unrelated neighbour such as access_token_expiry answer first,
// and the result is used as a bearer token for the address-book API.
func TestParseLocalAccessTokenMatchesTheExactKey(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"plain", "[options]\naccess_token = 'real'\n", "real"},
		{"double quoted", "[options]\naccess_token = \"real\"\n", "real"},
		{"spaced key", "[options]\naccess_token   =   'real'\n", "real"},
		{"neighbour key first", "[options]\naccess_token_expiry = 'bogus'\naccess_token = 'real'\n", "real"},
		{"only a neighbour key", "[options]\naccess_token_expiry = 'bogus'\n", ""},
		{"plural neighbour", "[options]\naccess_tokens = 'bogus'\n", ""},
		{"outside options", "[other]\naccess_token = 'bogus'\n", ""},
		{"no table", "access_token = 'bogus'\n", ""},
		{"commented out", "[options]\n# access_token = 'bogus'\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "RustDesk_local.toml")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := parseLocalAccessToken(path); got != tc.want {
				t.Errorf("parseLocalAccessToken = %q, want %q\nfile:\n%s", got, tc.want, tc.body)
			}
		})
	}
}
