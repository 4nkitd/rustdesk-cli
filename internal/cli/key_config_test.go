package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfiguredKeyScopeAndPrecedence(t *testing.T) {
	t.Setenv("RDC_CONFIG", filepath.Join(t.TempDir(), "config.toml"))
	t.Setenv("RDC_KEY", "")
	t.Setenv("RDC_SERVER", "")
	if err := os.WriteFile(os.Getenv("RDC_CONFIG"), []byte("server = \"fixture.invalid\"\nkey = \"configured-public-key\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		flags []string
		env   string
		want  string
	}{
		{"configured", nil, "", "configured-public-key"},
		{"normalized server", []string{"--server", "FIXTURE.invalid:21116"}, "", "configured-public-key"},
		{"different server", []string{"--server", "other.invalid"}, "", ""},
		{"environment", nil, "environment-public-key", "environment-public-key"},
		{"flag", []string{"--key", "flag-public-key"}, "environment-public-key", "flag-public-key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("RDC_KEY", tc.env)
			cmd := NewRootCmd()
			if err := cmd.ParseFlags(tc.flags); err != nil {
				t.Fatal(err)
			}
			if got := getKeyFlag(cmd); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTokenServerScopeWebSocket(t *testing.T) {
	cases := map[string]string{
		"wss://Example.COM":                "wss://example.com/ws/id",
		"https://EXAMPLE.com/custom":       "wss://example.com/custom",
		"ws://127.0.0.1:8799":              "ws://127.0.0.1:8799/ws/id",
		"http://127.0.0.1:8799/":           "ws://127.0.0.1:8799/ws/id",
		"WSS://Rustdesk.Example/ws/id?x=1": "wss://rustdesk.example/ws/id?x=1",
		"FIXTURE.invalid:21116":            "fixture.invalid:21116",
	}
	for input, want := range cases {
		if got := tokenServerScope(input); got != want {
			t.Errorf("tokenServerScope(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestConfiguredWebSocketKeyScope(t *testing.T) {
	t.Setenv("RDC_CONFIG", filepath.Join(t.TempDir(), "config.toml"))
	t.Setenv("RDC_KEY", "")
	t.Setenv("RDC_SERVER", "")
	if err := os.WriteFile(os.Getenv("RDC_CONFIG"), []byte("server = \"wss://Example.invalid/ws/id\"\nkey = \"ws-public-key\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		flags []string
		want  string
	}{
		{nil, "ws-public-key"},
		{[]string{"--server", "WSS://EXAMPLE.invalid"}, "ws-public-key"},
		{[]string{"--server", "wss://example.invalid/other"}, ""},
	} {
		cmd := NewRootCmd()
		if err := cmd.ParseFlags(tc.flags); err != nil {
			t.Fatal(err)
		}
		if got := getKeyFlag(cmd); got != tc.want {
			t.Fatalf("flags %v: got %q, want %q", tc.flags, got, tc.want)
		}
	}
}
