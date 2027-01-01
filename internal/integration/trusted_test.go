package integration

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/4nkitd/rustdesk-cli/internal/config"
	"github.com/4nkitd/rustdesk-cli/internal/hbb"
)

func TestCLITrustedDeviceEnrollmentAndReuse(t *testing.T) {
	h := buildCLI(t)

	t.Run("auth trust issuance persists encrypted token", func(t *testing.T) {
		token := bytes.Repeat([]byte{0x5b}, 32)
		fixture := trustedPeerFixture(t, token, true)
		home := t.TempDir()
		result := h.runHome(t, home, append(fixture.args, "auth", "trust", fixtureID, "--otp", "012345", "--json")...)
		result.requireCode(t, 0)
		fixture.rendezvous.check(t)
		fixture.peer.check(t)
		var obj map[string]any
		requireJSON(t, result.stdout, &obj)
		if obj["action"] != "trust" || obj["peer_id"] != fixtureID || obj["trusted_device_saved"] != true {
			t.Fatalf("unexpected auth trust JSON: %s", result.stdout)
		}
		configPath := filepath.Join(home, "config.toml")
		t.Setenv("RDC_CONFIG", configPath)
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		stored, scope, ok := cfg.TrustedDevice(fixtureID)
		if !ok || scope != fixture.scope {
			t.Fatalf("stored token = %q scope=%q ok=%v, want scope %q", stored, scope, ok, fixture.scope)
		}
		decrypted, err := hbb.DecryptTrustedDeviceToken(stored)
		if err != nil || !bytes.Equal(decrypted, token) {
			t.Fatalf("stored token decrypt = %x, %v", decrypted, err)
		}
		for _, secret := range append(append([]string{stored, fixture.scope}, hbb.TrustedDeviceTokenSecretForms(token)...), "012345", fixturePassword) {
			if secret != "" && (strings.Contains(result.stdout, secret) || strings.Contains(result.stderr, secret)) {
				t.Fatalf("auth trust output leaked %q", secret)
			}
		}
	})

	t.Run("stored token is reused without OTP", func(t *testing.T) {
		token := bytes.Repeat([]byte{0x5c}, 32)
		fixture := trustedPeerFixture(t, token, false)
		encrypted, err := hbb.EncryptTrustedDeviceToken(token)
		if err != nil {
			t.Fatal(err)
		}
		home := t.TempDir()
		configPath := filepath.Join(home, "config.toml")
		t.Setenv("RDC_CONFIG", configPath)
		cfg := &config.Config{
			Peers: map[string]config.Peer{
				fixtureID: {Password: fixturePassword, TrustedDeviceToken: encrypted, TrustedDeviceScope: fixture.scope},
			},
		}
		if err := cfg.Save(); err != nil {
			t.Fatal(err)
		}
		before, err := os.ReadFile(configPath)
		if err != nil {
			t.Fatal(err)
		}
		result := h.runHome(t, home, append(fixture.args, "doctor", fixtureID, "--json")...)
		result.requireCode(t, 0)
		fixture.rendezvous.check(t)
		fixture.peer.check(t)
		var diag hbb.Diagnostics
		if err := json.Unmarshal([]byte(result.stdout), &diag); err != nil || !diag.OK {
			t.Fatalf("doctor JSON = %q err=%v", result.stdout, err)
		}
		if diag.Capabilities["terminal"] != "advertised" || diag.Capabilities["port_forward_mux"] != "not_advertised" {
			t.Fatalf("diagnostic capabilities = %v", diag.Capabilities)
		}
		after, err := os.ReadFile(configPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Fatal("doctor with stored token modified config")
		}
		for _, secret := range append([]string{encrypted, fixture.scope}, hbb.TrustedDeviceTokenSecretForms(token)...) {
			if secret != "" && strings.Contains(result.stdout+result.stderr, secret) {
				t.Fatalf("doctor output leaked %q", secret)
			}
		}
	})
}
