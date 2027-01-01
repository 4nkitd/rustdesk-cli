package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestTrustedDeviceConfigRoundTrip(t *testing.T) {
	path := writeTempConfig(t, `server = "srv.example.com:21116"

[peers."123456789"]
password = "pw"
name = "home"
allow_insecure = true
trusted_device_token = "00Y2FuYXJ5LXRydXN0ZWQtZGV2aWNlLXRva2Vu"
trusted_device_scope = "v2|srv.example.com:21116|abcdef"
`)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	token, scope, ok := cfg.TrustedDevice("123456789")
	if !ok || token != "00Y2FuYXJ5LXRydXN0ZWQtZGV2aWNlLXRva2Vu" || scope != "v2|srv.example.com:21116|abcdef" {
		t.Fatalf("TrustedDevice = %q, %q, %v", token, scope, ok)
	}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := `server = "srv.example.com:21116"
key = ""
access_token = ""
api_server = ""
api_username = ""
api_password = ""

[peers."123456789"]
password = "pw"
name = "home"
allow_insecure = true
trusted_device_token = "00Y2FuYXJ5LXRydXN0ZWQtZGV2aWNlLXRva2Vu"
trusted_device_scope = "v2|srv.example.com:21116|abcdef"
`
	if string(data) != want {
		t.Fatalf("saved config mismatch:\ngot:\n%s\nwant:\n%s", data, want)
	}
	reloaded, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.ClearTrustedDevice("123456789") {
		t.Fatal("ClearTrustedDevice returned false")
	}
	if reloaded.ClearTrustedDevice("123456789") {
		t.Fatal("second ClearTrustedDevice returned true")
	}
	if _, _, ok := reloaded.TrustedDevice("123456789"); ok {
		t.Fatal("cleared trusted device still present")
	}
	if got := reloaded.PasswordForPeer("123456789"); got != "pw" {
		t.Fatalf("clearing trusted device changed password: %q", got)
	}
	reloaded.SetTrustedDevice("123456789", "tok", "scope")
	if token, scope, ok := reloaded.TrustedDevice("123456789"); !ok || token != "tok" || scope != "scope" {
		t.Fatalf("SetTrustedDevice round trip = %q %q %v", token, scope, ok)
	}
}

func TestTrustedDeviceConfigOmittedWhenEmptyAndMalformedLoads(t *testing.T) {
	path := writeTempConfig(t, `[peers."1"]
password = "pw"
trusted_device_token = "not-a-valid-encrypted-token!!!"
trusted_device_scope = "v2|srv:21116|deadbeef"
`)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("malformed token broke config load: %v", err)
	}
	if cfg.Peers["1"].TrustedDeviceToken != "not-a-valid-encrypted-token!!!" {
		t.Fatal("malformed token was not preserved")
	}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `trusted_device_token = "not-a-valid-encrypted-token!!!"`) {
		t.Fatalf("saved config lost token: %s", data)
	}

	emptyPath := writeTempConfig(t, `[peers."1"]
password = "pw"
`)
	empty, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := empty.Save(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(emptyPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "trusted_device") {
		t.Fatalf("empty trusted-device fields were written:\n%s", raw)
	}
}

func TestConfigUpdatePreservesOtherPeersAndConcurrentWrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	t.Setenv("RDC_CONFIG", path)
	initial := &Config{
		Server: "srv.example",
		Peers: map[string]Peer{
			"keep": {Name: "keep", Password: "keep-pw", TrustedDeviceToken: "00keep", TrustedDeviceScope: "scope-keep"},
		},
		Tags: map[string][]string{"keep": {"prod"}},
	}
	if err := initial.Save(); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		id := "peer-" + string(rune('a'+i))
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- Update(func(cfg *Config) error {
				cfg.SetTrustedDevice(id, "00token-"+id, "v2|srv.example:21116|"+id)
				return nil
			})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if token, scope, ok := loaded.TrustedDevice("keep"); !ok || token != "00keep" || scope != "scope-keep" {
		t.Fatalf("existing peer changed: %q %q %v", token, scope, ok)
	}
	if loaded.Peers["keep"].Password != "keep-pw" || loaded.Peers["keep"].Name != "keep" {
		t.Fatal("existing peer fields changed")
	}
	if tags := loaded.TagsFor("keep"); len(tags) != 1 || tags[0] != "prod" {
		t.Fatalf("existing tags changed: %v", tags)
	}
	for i := 0; i < 16; i++ {
		id := "peer-" + string(rune('a'+i))
		if token, _, ok := loaded.TrustedDevice(id); !ok || token != "00token-"+id {
			t.Fatalf("concurrent update lost %s: %q %v", id, token, ok)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("config mode = %o, want 600", info.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "config.toml" {
		t.Fatalf("unexpected config directory entries: %v", entries)
	}

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sentinel := errors.New("abort")
	if err := Update(func(cfg *Config) error {
		cfg.SetTrustedDevice("peer-a", "changed", "changed")
		return sentinel
	}); !errors.Is(err, sentinel) {
		t.Fatalf("Update error = %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("failed Update changed config")
	}
}

func TestConfigUpdateCreatesMissingPrivateConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "config.toml")
	t.Setenv("RDC_CONFIG", path)
	if err := Update(func(cfg *Config) error {
		cfg.SetTrustedDevice("42", "token", "scope")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o", info.Mode().Perm())
	}
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if token, scope, ok := cfg.TrustedDevice("42"); !ok || token != "token" || scope != "scope" {
		t.Fatalf("stored trusted device = %q %q %v", token, scope, ok)
	}
}

func TestClearTrustedDeviceIfPreservesNewerCredential(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	t.Setenv("RDC_CONFIG", path)
	scope := "v2|srv.example:21116|deadbeef"
	initial := &Config{
		Server: "srv.example",
		Peers: map[string]Peer{
			"42": {Name: "home", Password: "pw", TrustedDeviceToken: "00old", TrustedDeviceScope: scope},
		},
		Tags: map[string][]string{},
	}
	if err := initial.Save(); err != nil {
		t.Fatal(err)
	}
	if err := Update(func(cfg *Config) error {
		cfg.SetTrustedDevice("42", "00new", scope)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := Update(func(cfg *Config) error {
		if cfg.ClearTrustedDeviceIf("42", "00old", scope) {
			t.Fatal("stale conditional clear removed a newer token")
		}
		if cfg.ClearTrustedDeviceIf("42", "00new", "v2|other:21116|deadbeef") {
			t.Fatal("conditional clear removed a token with a different scope")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if token, gotScope, ok := loaded.TrustedDevice("42"); !ok || token != "00new" || gotScope != scope {
		t.Fatalf("newer token was not preserved: %q %q %v", token, gotScope, ok)
	}
	if err := Update(func(cfg *Config) error {
		if !cfg.ClearTrustedDeviceIf("42", "00new", scope) {
			t.Fatal("matching conditional clear did not clear")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	loaded, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := loaded.TrustedDevice("42"); ok {
		t.Fatal("matching conditional clear left token")
	}
	if loaded.Peers["42"].Password != "pw" || loaded.Peers["42"].Name != "home" {
		t.Fatal("conditional clear changed unrelated fields")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("config mode = %o", info.Mode().Perm())
	}
}
