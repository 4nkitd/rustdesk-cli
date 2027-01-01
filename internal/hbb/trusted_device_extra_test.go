package hbb

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func trustedExtraToken() []byte {
	return bytes.Repeat([]byte("~?"), 16)
}

func assertNoTrustedForms(t *testing.T, label, text string, secrets []string) {
	t.Helper()
	for _, secret := range secrets {
		if secret != "" && strings.Contains(text, secret) {
			t.Fatalf("%s leaked secret %q: %q", label, secret, text)
		}
	}
}

func TestTrustedDeviceRedactionAllFormsAndScope(t *testing.T) {
	token := trustedExtraToken()
	scope := trustedTestScope()
	forms := TrustedDeviceTokenSecretForms(token)
	if len(forms) != 7 {
		t.Fatalf("secret forms = %d, want 7", len(forms))
	}
	wantForms := map[string]bool{
		string(token): true, hex.EncodeToString(token): true, strings.ToUpper(hex.EncodeToString(token)): true,
		base64.StdEncoding.EncodeToString(token): true, base64.RawStdEncoding.EncodeToString(token): true,
		base64.URLEncoding.EncodeToString(token): true, base64.RawURLEncoding.EncodeToString(token): true,
	}
	for _, form := range forms {
		if !wantForms[form] {
			t.Fatalf("unexpected secret form %q", form)
		}
	}
	secrets := append(append([]string(nil), forms...), scope, "trusted-password-canary", "trusted-token-canary", "trusted-key-canary", "654321")
	reflection := strings.Join(secrets, " | ")
	opts := DialOpts{
		Password: "trusted-password-canary", Token: "trusted-token-canary", Key: "trusted-key-canary", OTP: "654321",
		TrustedDeviceToken: token, TrustedDeviceScope: scope,
	}
	c := &Conn{opts: opts}
	assertNoTrustedForms(t, "PeerText", c.PeerText(reflection), secrets)
	assertNoTrustedForms(t, "PeerError", c.PeerError(reflection).Error(), secrets)
	diag := diagnosticTextExtra(reflection, opts)
	if diag == nil {
		t.Fatal("diagnosticTextExtra dropped reflected text")
	}
	assertNoTrustedForms(t, "diagnosticText", *diag, secrets)
	assertNoTrustedForms(t, "debug sanitize", sanitizePeerText(reflection, dialSecretForms(opts)...), secrets)
}

func TestTrustedDeviceTokenClearedAfterLoginRedactionRetained(t *testing.T) {
	token := trustedExtraToken()
	scope := trustedTestScope()
	forms := TrustedDeviceTokenSecretForms(token)
	secrets := append(append([]string(nil), forms...), scope)
	reflection := strings.Join(secrets, " | ")

	t.Run("stored token", func(t *testing.T) {
		opts := DialOpts{
			Server: trustedTestServer(), Password: "password", Yes: true, Timeout: time.Second,
			TrustedDeviceToken: token, TrustedDeviceScope: scope,
		}
		c, _, err := runTrustedLoginMock(t, opts, nil, func(sc *SecureConn) error {
			if err := writeProtoMessage(sc, auth2FAHash("challenge")); err != nil {
				return err
			}
			msg, err := readProtoMessage(sc)
			if err != nil {
				return err
			}
			if !bytes.Equal(msg.GetLoginRequest().GetTrustedDeviceV2Token(), token) {
				return errors.New("stored token was not sent")
			}
			return writeProtoMessage(sc, trustedResponseSuccess(nil, true))
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(c.opts.TrustedDeviceToken) != 0 || len(c.trustedDevice.token) != 0 || len(c.trustedDevice.responseToken) != 0 {
			t.Fatalf("decrypted token retained after login: opts=%x state=%x response=%x",
				c.opts.TrustedDeviceToken, c.trustedDevice.token, c.trustedDevice.responseToken)
		}
		assertNoTrustedForms(t, "PeerText after login", c.PeerText(reflection), secrets)
	})

	t.Run("issued token", func(t *testing.T) {
		opts := DialOpts{
			Server: trustedTestServer(), Password: "password", OTP: "012345", Yes: true, Timeout: time.Second,
			TrustDevice: true,
			OnTrustedDeviceToken: func([]byte, string) error {
				return nil
			},
		}
		c, _, err := runTrustedLoginMock(t, opts, nil, func(sc *SecureConn) error {
			if err := writeProtoMessage(sc, auth2FAHash("challenge")); err != nil {
				return err
			}
			if _, err := readProtoMessage(sc); err != nil {
				return err
			}
			if err := writeProtoMessage(sc, trustedResponseError("2FA Required", true)); err != nil {
				return err
			}
			if _, err := readProtoMessage(sc); err != nil {
				return err
			}
			return writeProtoMessage(sc, trustedResponseSuccess(token, true))
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(c.opts.TrustedDeviceToken) != 0 || len(c.trustedDevice.token) != 0 || len(c.trustedDevice.responseToken) != 0 {
			t.Fatalf("issued token retained after login: opts=%x state=%x response=%x",
				c.opts.TrustedDeviceToken, c.trustedDevice.token, c.trustedDevice.responseToken)
		}
		assertNoTrustedForms(t, "PeerText after issued token", c.PeerText(strings.Join(forms, " | ")), forms)
	})
}

func TestTrustedDeviceWrongLengthTokenDoesNotPolluteRedaction(t *testing.T) {
	for _, tc := range []struct {
		name     string
		issued   []byte
		probe    string
		secrets  []string
		checkRaw bool
	}{
		{name: "tiny", issued: []byte("q"), probe: "tiny q q", secrets: []string{"q"}},
		{name: "huge", issued: bytes.Repeat([]byte("Q"), 1024), probe: "prefix " + string(bytes.Repeat([]byte("Q"), 1024)) + " suffix", secrets: []string{string(bytes.Repeat([]byte("Q"), 1024))}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := DialOpts{
				Server: trustedTestServer(), Password: "password", OTP: "012345", Yes: true, Timeout: time.Second, TrustDevice: true,
				OnTrustedDeviceToken: func([]byte, string) error {
					t.Error("wrong-length token saved")
					return nil
				},
			}
			c, _, err := runTrustedLoginMock(t, opts, nil, func(sc *SecureConn) error {
				if err := writeProtoMessage(sc, auth2FAHash("challenge")); err != nil {
					return err
				}
				if _, err := readProtoMessage(sc); err != nil {
					return err
				}
				if err := writeProtoMessage(sc, trustedResponseError("2FA Required", true)); err != nil {
					return err
				}
				if _, err := readProtoMessage(sc); err != nil {
					return err
				}
				return writeProtoMessage(sc, trustedResponseSuccess(tc.issued, true))
			})
			if err == nil || trustedDeviceErrorCode(err) != "trusted_device_invalid" {
				t.Fatalf("err = %v code=%q", err, trustedDeviceErrorCode(err))
			}
			if got := c.PeerText(tc.probe); got != tc.probe {
				t.Fatalf("wrong-length token polluted redaction: %q", got)
			}
		})
	}
}

func TestTrustedDeviceServerErrorCallbackClearsConditionalToken(t *testing.T) {
	token := trustedExtraToken()
	scope := trustedTestScope()
	serverMessage := "Trusted-device credential expired or was revoked; reconnect and authenticate again"

	t.Run("token sent", func(t *testing.T) {
		var rejected []string
		opts := DialOpts{
			Server: trustedTestServer(), Password: "password", Yes: true, Timeout: time.Second,
			TrustedDeviceToken: token, TrustedDeviceScope: scope,
		}
		opts.OnTrustedDeviceRejected = func(got string) error {
			rejected = append(rejected, got)
			return nil
		}
		_, _, err := runTrustedLoginMock(t, opts, nil, func(sc *SecureConn) error {
			if err := writeProtoMessage(sc, auth2FAHash("challenge")); err != nil {
				return err
			}
			msg, err := readProtoMessage(sc)
			if err != nil {
				return err
			}
			lr := msg.GetLoginRequest()
			if !bytes.Equal(lr.GetTrustedDeviceV2Token(), token) || !lr.GetTrustedDeviceV2Supported() {
				return errors.New("stored token was not sent before server error")
			}
			return writeProtoMessage(sc, trustedResponseError(serverMessage, true))
		})
		if err == nil || trustedDeviceErrorCode(err) != "trusted_device_rejected" || !strings.Contains(err.Error(), "expired or was revoked") {
			t.Fatalf("err = %v code=%q", err, trustedDeviceErrorCode(err))
		}
		if len(rejected) != 1 || rejected[0] != scope {
			t.Fatalf("rejection callback = %v, want [%q]", rejected, scope)
		}
	})

	t.Run("token not sent", func(t *testing.T) {
		called := false
		opts := DialOpts{
			Server: trustedTestServer(), Password: "password", Yes: true, Timeout: time.Second,
			TrustedDeviceToken: token, TrustedDeviceScope: "v2|other.example:21116|deadbeef",
		}
		opts.OnTrustedDeviceRejected = func(string) error {
			called = true
			return nil
		}
		_, _, err := runTrustedLoginMock(t, opts, nil, func(sc *SecureConn) error {
			if err := writeProtoMessage(sc, auth2FAHash("challenge")); err != nil {
				return err
			}
			msg, err := readProtoMessage(sc)
			if err != nil {
				return err
			}
			lr := msg.GetLoginRequest()
			if len(lr.GetTrustedDeviceV2Token()) != 0 || !lr.GetTrustedDeviceV2Supported() {
				return errors.New("scope-mismatched token was sent")
			}
			return writeProtoMessage(sc, trustedResponseError(serverMessage, true))
		})
		if err == nil || trustedDeviceErrorCode(err) != "trusted_device_rejected" {
			t.Fatalf("err = %v code=%q", err, trustedDeviceErrorCode(err))
		}
		if called {
			t.Fatal("rejection callback ran without a sent token")
		}
	})
}

func TestTrustedDeviceOutOfSyncErrorWording(t *testing.T) {
	const serverMessage = "Trusted-device authentication settings are out of sync; reconnect after configuration sync"
	err := trustedDeviceServerError(serverMessage)
	if err == nil {
		t.Fatal("out-of-sync server error was not mapped")
	}
	if !strings.Contains(err.Error(), "out of sync") || strings.Contains(err.Error(), "changed") {
		t.Fatalf("out-of-sync wording = %q", err.Error())
	}
	if trustedDeviceErrorCode(err) != "trusted_device_rejected" {
		t.Fatalf("out-of-sync code = %q", trustedDeviceErrorCode(err))
	}
}
