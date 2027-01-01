package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/nacl/secretbox"

	"github.com/4nkitd/rustdesk-cli/internal/config"
	"github.com/4nkitd/rustdesk-cli/internal/hbb"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func extraTrustedToken() []byte {
	return bytes.Repeat([]byte("~?"), 16)
}

func extraTamperTrustedBlob(t *testing.T, blob string) string {
	t.Helper()
	payload, err := base64.StdEncoding.DecodeString(blob[2:])
	if err != nil {
		t.Fatal(err)
	}
	payload[len(payload)-1] ^= 1
	return "00" + base64.StdEncoding.EncodeToString(payload)
}

func extraWrongMachineTrustedBlob(token []byte) string {
	var key [32]byte
	for i := range key {
		key[i] = 0xA5
	}
	var nonce [24]byte
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}
	payload := append([]byte{1}, nonce[:]...)
	sealed := secretbox.Seal(payload, token, &nonce, &key)
	return "00" + base64.StdEncoding.EncodeToString(sealed)
}

func TestTrustedDeviceCLIAuditRedactionAllFormsScopeAndBlob(t *testing.T) {
	setupExecTestEnv(t)
	token := extraTrustedToken()
	encrypted, err := hbb.EncryptTrustedDeviceToken(token)
	if err != nil {
		t.Fatal(err)
	}
	scope := "v2|audit.example:21116|deadbeef"
	saveExecTestConfig(t, &config.Config{
		Server: "audit.example",
		Peers: map[string]config.Peer{
			"123456789": {Name: "home", Password: "audit-peer-pw", TrustedDeviceToken: encrypted, TrustedDeviceScope: scope},
		},
	})
	cmd := &cobra.Command{Use: "test"}
	registerCommonFlags(cmd)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := cmd.ParseFlags([]string{"--audit-log", auditPath}); err != nil {
		t.Fatal(err)
	}
	if _, err := dialOptsChecked(cmd, "123456789", "audit-peer-pw", pb.ConnType_DEFAULT_CONN); err != nil {
		t.Fatal(err)
	}
	forms := hbb.TrustedDeviceTokenSecretForms(token)
	if len(forms) != 7 {
		t.Fatalf("secret forms = %d, want 7", len(forms))
	}
	secrets := append(append([]string(nil), forms...), scope, encrypted, "audit-peer-pw")
	if err := writeAuditEvent(cmd, AuditEvent{
		Action: "secret-test", Outcome: "failure", Error: strings.Join(secrets, " | "),
	}); err != nil {
		t.Fatal(err)
	}
	raw := readFileString(t, auditPath)
	for _, secret := range secrets {
		if secret != "" && strings.Contains(raw, secret) {
			t.Fatalf("audit leaked %q: %s", secret, raw)
		}
	}
	if !strings.Contains(raw, "[redacted]") {
		t.Fatalf("audit did not record redaction: %s", raw)
	}
	// auditSecrets itself must include the encrypted config blob and scope.
	listed := auditSecrets(cmd)
	foundToken, foundScope := false, false
	for _, secret := range listed {
		if secret == encrypted {
			foundToken = true
		}
		if secret == scope {
			foundScope = true
		}
	}
	if !foundToken || !foundScope {
		t.Fatalf("auditSecrets missing encrypted=%v scope=%v", foundToken, foundScope)
	}
}

func TestTrustedDeviceCLITamperedAndWrongMachineBlobIgnoredNeverSent(t *testing.T) {
	token := extraTrustedToken()
	valid, err := hbb.EncryptTrustedDeviceToken(token)
	if err != nil {
		t.Fatal(err)
	}
	tampered := extraTamperTrustedBlob(t, valid)
	wrongMachine := extraWrongMachineTrustedBlob(token)
	for _, blob := range []string{valid, tampered, wrongMachine} {
		if blob != valid {
			if _, err := hbb.DecryptTrustedDeviceToken(blob); err == nil {
				t.Fatalf("invalid blob decrypted: %q", blob)
			}
		}
	}
	for _, tc := range []struct {
		name string
		blob string
	}{
		{"tampered valid base64", tampered},
		{"wrong machine key", wrongMachine},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
				if !login.GetTrustedDeviceV2Supported() || len(login.GetTrustedDeviceV2Token()) != 0 || len(login.GetHwid()) != 0 {
					return errors.New("unreadable credential was sent to peer")
				}
				return statusWritePeerMsg(sc, trustedPeerSuccess(nil, true))
			})
			cfg := mock.config("pw")
			cfg.SetTrustedDevice("123456789", tc.blob, mock.scope())
			configPath := setupExecTestEnv(t)
			saveExecTestConfig(t, cfg)
			before := readFileString(t, configPath)
			out, err := runCLI(t, "doctor", "123456789", "--relay", "--timeout", "2s")
			if err != nil {
				t.Fatalf("doctor failed: %v\n%s", err, out)
			}
			if !strings.Contains(out, "ignored unreadable saved trusted-device credential") {
				t.Fatalf("missing unreadable credential note: %q", out)
			}
			if readFileString(t, configPath) != before {
				t.Fatal("read-only doctor changed malformed credential")
			}
			if strings.Contains(out, tc.blob) || strings.Contains(out, hex.EncodeToString(token)) || strings.Contains(out, base64.StdEncoding.EncodeToString(token)) {
				t.Fatalf("output leaked credential: %q", out)
			}
			logins := mock.loginRequests()
			if len(logins) != 1 || len(logins[0].GetTrustedDeviceV2Token()) != 0 || !logins[0].GetTrustedDeviceV2Supported() {
				t.Fatalf("login requests = %v", logins)
			}
		})
	}
}

func TestTrustedDeviceCLIUnsecuredNonDirectIDRejectsTrustDevice(t *testing.T) {
	t.Setenv("RDC_DEBUG", "")
	mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
		return errors.New("unsecured connection must not receive login")
	})
	mock.setUnsigned()
	cfg := mock.config("pw")
	configPath := setupExecTestEnv(t)
	saveExecTestConfig(t, cfg)
	before := readFileString(t, configPath)
	out, err := runCLI(t, "doctor", "123456789", "--yes", "--trust-device", "--otp", "012345", "--relay", "--timeout", "2s", "--json")
	var de *hbb.DiagnosticError
	if !errors.As(err, &de) || de.Code != "trusted_device_unsupported" || !strings.Contains(de.Message, "authenticated encrypted connection") {
		t.Fatalf("unsecured trust rejection err=%T %v out=%s", err, err, out)
	}
	if lr := mock.loginRequests(); len(lr) != 0 {
		t.Fatalf("unsecured connection sent login requests: %v", lr)
	}
	if strings.Contains(out, "012345") {
		t.Fatalf("rejection output leaked OTP: %s", out)
	}
	if readFileString(t, configPath) != before {
		t.Fatal("unsecured rejection changed config")
	}
}

func TestTrustedDeviceCLIAuthTrustReplacesExistingCredential(t *testing.T) {
	setupExecTestEnv(t)
	oldToken := trustedToken(0x10)
	newToken := trustedToken(0x50)
	mock := newTrustedCLIMock(t, "123456789", trustedEnrollHandler(newToken))
	oldEncrypted, err := hbb.EncryptTrustedDeviceToken(oldToken)
	if err != nil {
		t.Fatal(err)
	}
	cfg := mock.config("pw")
	cfg.SetTrustedDevice("123456789", oldEncrypted, mock.scope())
	saveExecTestConfig(t, cfg)
	out, err := runCLI(t, "auth", "trust", "123456789", "--otp", "012345", "--relay", "--timeout", "2s")
	if err != nil {
		t.Fatalf("auth trust replacement failed: %v\n%s", err, out)
	}
	logins := mock.loginRequests()
	if len(logins) != 1 || len(logins[0].GetTrustedDeviceV2Token()) != 0 || !logins[0].GetTrustedDeviceV2Supported() {
		t.Fatalf("auth trust reused existing token: %v", logins)
	}
	loaded, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	stored, scope, ok := loaded.TrustedDevice("123456789")
	if !ok || scope != mock.scope() || stored == oldEncrypted {
		t.Fatalf("credential not replaced: %q scope=%q ok=%v", stored, scope, ok)
	}
	decrypted, err := hbb.DecryptTrustedDeviceToken(stored)
	if err != nil || !bytes.Equal(decrypted, newToken) {
		t.Fatalf("stored token = %x err=%v", decrypted, err)
	}
}

func TestTrustedDeviceCLIConditionalSaveDoesNotOverwriteNewerCredential(t *testing.T) {
	setupExecTestEnv(t)
	oldToken := trustedToken(0x20)
	newerToken := trustedToken(0x60)
	candidateToken := trustedToken(0x70)
	scope := "v2|race.example:21116|deadbeef"
	oldEncrypted, err := hbb.EncryptTrustedDeviceToken(oldToken)
	if err != nil {
		t.Fatal(err)
	}
	newerEncrypted, err := hbb.EncryptTrustedDeviceToken(newerToken)
	if err != nil {
		t.Fatal(err)
	}
	saveExecTestConfig(t, &config.Config{
		Server: "race.example",
		Peers: map[string]config.Peer{
			"123456789": {Name: "home", Password: "pw", TrustedDeviceToken: oldEncrypted, TrustedDeviceScope: scope},
		},
	})
	cmd := &cobra.Command{Use: "test"}
	registerCommonFlags(cmd)
	if err := cmd.ParseFlags([]string{"--trust-device"}); err != nil {
		t.Fatal(err)
	}
	opts, err := dialOptsChecked(cmd, "123456789", "pw", pb.ConnType_DEFAULT_CONN)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Update(func(fresh *config.Config) error {
		fresh.SetTrustedDevice("123456789", newerEncrypted, scope)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := opts.OnTrustedDeviceRejected(scope); err != nil {
		t.Fatalf("conditional clear returned error: %v", err)
	}
	if err := opts.OnTrustedDeviceToken(candidateToken, scope); err == nil {
		t.Fatal("conditional save overwrote a newer credential")
	}
	loaded, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	stored, loadedScope, ok := loaded.TrustedDevice("123456789")
	if !ok || stored != newerEncrypted || loadedScope != scope {
		t.Fatalf("newer credential changed: %q scope=%q ok=%v", stored, loadedScope, ok)
	}
}

func TestTrustedDeviceCLIIssuedTokenRedactedFromDiagnosticsPeerInfo(t *testing.T) {
	setupExecTestEnv(t)
	token := extraTrustedToken()
	forms := hbb.TrustedDeviceTokenSecretForms(token)
	version := strings.Join(forms[0:3], " ")
	platform := strings.Join(forms[3:5], " ")
	hostname := strings.Join(forms[5:], " ")
	mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
		if !login.GetTrustedDeviceV2Supported() || len(login.GetTrustedDeviceV2Token()) != 0 {
			return errors.New("enrollment login request wrong")
		}
		if err := statusWritePeerMsg(sc, trustedPeerError("2FA Required", true)); err != nil {
			return err
		}
		msg := &pb.Message{}
		if err := statusReadPeerMsg(sc, msg); err != nil {
			return err
		}
		auth := msg.GetAuth_2Fa()
		if auth == nil || auth.GetCode() != "012345" || !auth.GetTrustThisDevice() {
			return errors.New("enrollment Auth2FA wrong")
		}
		return statusWritePeerMsg(sc, &pb.Message{Union: &pb.Message_LoginResponse{LoginResponse: &pb.LoginResponse{
			Union: &pb.LoginResponse_PeerInfo{PeerInfo: &pb.PeerInfo{
				Version: version, Platform: platform, Hostname: hostname,
			}},
			TrustedDeviceV2Supported: true,
			TrustedDeviceV2Token:     token,
		}}})
	})
	saveExecTestConfig(t, mock.config("pw"))
	auditPath := filepath.Join(t.TempDir(), "diagnostics-audit.jsonl")
	out, err := runCLI(t, "doctor", "123456789", "--trust-device", "--otp", "012345", "--relay", "--timeout", "2s", "--json", "--audit-log", auditPath)
	if err != nil {
		t.Fatalf("doctor enrollment failed: %v\n%s", err, out)
	}
	audit := readFileString(t, auditPath)
	secrets := append(append([]string(nil), forms...), mock.scope())
	stored, scope, ok := func() (string, string, bool) {
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		return cfg.TrustedDevice("123456789")
	}()
	if !ok || scope != mock.scope() {
		t.Fatalf("enrollment did not save token: %q %q %v", stored, scope, ok)
	}
	secrets = append(secrets, stored)
	for _, secret := range secrets {
		if secret != "" && (strings.Contains(out, secret) || strings.Contains(audit, secret)) {
			t.Fatalf("diagnostics/audit leaked %q\nout=%s\naudit=%s", secret, out, audit)
		}
	}
	var diag hbb.Diagnostics
	if err := json.Unmarshal([]byte(out), &diag); err != nil || !diag.OK {
		t.Fatalf("diagnostics JSON = %q err=%v", out, err)
	}
}

func TestTrustedDeviceCLIRejectedTokenReadOnlyCommands(t *testing.T) {
	oldToken := trustedToken(0x33)
	encrypted, err := hbb.EncryptTrustedDeviceToken(oldToken)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		command string
		bench   bool
		run     func(t *testing.T, withOTP bool)
	}{
		{"info", "info", false, nil},
		{"doctor", "doctor", false, nil},
		{"bench", "bench", true, nil},
		{"status", "status", false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, withOTP := range []bool{false, true} {
				mode := "no OTP"
				if withOTP {
					mode = "OTP fallback"
				}
				t.Run(mode, func(t *testing.T) {
					mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
						if !bytes.Equal(login.GetTrustedDeviceV2Token(), oldToken) {
							return errors.New("stale token not sent")
						}
						if err := statusWritePeerMsg(sc, trustedPeerError("2FA Required", true)); err != nil {
							return err
						}
						if !withOTP {
							return nil
						}
						msg := &pb.Message{}
						if err := statusReadPeerMsg(sc, msg); err != nil {
							return err
						}
						auth := msg.GetAuth_2Fa()
						if auth == nil || auth.GetCode() != "012345" || auth.GetTrustThisDevice() {
							return errors.New("unexpected fallback Auth2FA")
						}
						if err := statusWritePeerMsg(sc, trustedPeerSuccess(nil, false)); err != nil {
							return err
						}
						if tc.bench {
							for {
								var next pb.Message
								if err := statusReadPeerMsg(sc, &next); err != nil {
									return nil
								}
								if next.GetTestDelay() == nil {
									return errors.New("unexpected bench message")
								}
								if err := statusWritePeerMsg(sc, &next); err != nil {
									return err
								}
							}
						}
						return nil
					})
					cfg := mock.config("pw")
					cfg.SetTrustedDevice("123456789", encrypted, mock.scope())
					configPath := setupExecTestEnv(t)
					saveExecTestConfig(t, cfg)
					before := readFileString(t, configPath)

					base := []string{tc.command, "123456789", "--relay", "--timeout", "2s"}
					if tc.bench {
						base = append(base, "--samples", "1")
					}
					if withOTP {
						base = append(base, "--otp", "012345")
					}
					if tc.command == "status" {
						base = append(base, "--json")
						out, errOut, err := runStatusCommand(t, base...)
						if withOTP {
							if err != nil {
								t.Fatalf("status OTP fallback failed: %v\n%s%s", err, out, errOut)
							}
							report := decodeStatusJSON(t, out)
							if !report.OK || report.TrustedDeviceSaved == nil || !*report.TrustedDeviceSaved {
								t.Fatalf("status OTP fallback report = %+v", report)
							}
						} else {
							if err == nil || statusExitCode(err) != 1 {
								t.Fatalf("status rejection exit = %v err=%v out=%s", statusExitCode(err), err, out)
							}
							report := decodeStatusJSON(t, out)
							if report.ProbeErrorCode != "trusted_device_rejected" {
								t.Fatalf("status rejection report = %+v", report)
							}
							joined := strings.Join(report.Hints, "\n")
							for _, want := range []string{"--otp", "auth trust", "auth forget"} {
								if !strings.Contains(joined, want) {
									t.Fatalf("status hints missing %q: %v", want, report.Hints)
								}
							}
						}
						if !strings.Contains(errOut, "re-enroll") || !strings.Contains(errOut, "auth forget") {
							t.Fatalf("status rejection note missing hint: %q", errOut)
						}
					} else {
						out, err := runCLI(t, base...)
						if withOTP {
							if err != nil {
								t.Fatalf("%s OTP fallback failed: %v\n%s", tc.command, err, out)
							}
						} else {
							if err == nil {
								t.Fatalf("%s accepted rejected token: %s", tc.command, out)
							}
							if !strings.Contains(err.Error(), "--otp") || !strings.Contains(err.Error(), "auth trust") || !strings.Contains(err.Error(), "auth forget") {
								t.Fatalf("%s rejection error missing hint: %v", tc.command, err)
							}
							if tc.command == "info" || tc.command == "doctor" {
								var de *hbb.DiagnosticError
								if !errors.As(err, &de) || de.Code != "trusted_device_rejected" {
									t.Fatalf("%s rejection error = %T %v", tc.command, err, err)
								}
							}
						}
					}
					if readFileString(t, configPath) != before {
						t.Fatalf("%s (%s) modified config", tc.command, mode)
					}
				})
			}
		})
	}
}

func TestTrustedDeviceCLITrustDeviceRejectedOnNoDialCommands(t *testing.T) {
	setupExecTestEnv(t)
	token := trustedToken(0x45)
	encrypted, err := hbb.EncryptTrustedDeviceToken(token)
	if err != nil {
		t.Fatal(err)
	}
	saveExecTestConfig(t, &config.Config{
		Server: "srv.example",
		Peers: map[string]config.Peer{
			"123456789": {Name: "home", Password: "pw", TrustedDeviceToken: encrypted, TrustedDeviceScope: "v2|srv.example:21116|abc"},
		},
		Tags: map[string][]string{"123456789": {"prod"}},
	})
	configPath := config.Path()
	before := readFileString(t, configPath)
	cases := [][]string{
		{"status", "--trust-device"},
		{"--trust-device"},
		{"config", "--trust-device"},
		{"config", "path", "--trust-device"},
		{"completion", "--trust-device"},
		{"completion", "bash", "--trust-device"},
		{"help", "--trust-device"},
		{"auth", "trust", "123456789", "--trust-device"},
		{"connect", "123456789", "--password", "pw", "--trust-device"},
		{"disconnect", "123456789", "--trust-device"},
		{"auth", "status", "--trust-device"},
		{"auth", "forget", "123456789", "--trust-device"},
		{"config", "check", "--trust-device"},
		{"tag", "ls", "--trust-device"},
		{"devices", "--trust-device"},
		{"ping", "123456789", "--trust-device"},
		{"version", "--trust-device"},
		{"session", "list", "--trust-device"},
		{"session", "use", "SESSION", "--trust-device"},
		{"session", "close", "SESSION", "--trust-device"},
		{"job", "status", "SESSION", "JOB", "--trust-device"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			out, err := runCLI(t, args...)
			var usage *UsageError
			if !errors.As(err, &usage) || statusExitCode(err) != 2 {
				t.Fatalf("%v: err=%T %v out=%q, want usage error", args, err, err, out)
			}
			if !strings.Contains(err.Error(), "--trust-device") {
				t.Fatalf("%v error does not mention --trust-device: %v", args, err)
			}
			if readFileString(t, configPath) != before {
				t.Fatalf("%v modified config", args)
			}
		})
	}
}

func TestDiagnosticDialErrorClassificationUsesTypedErrors(t *testing.T) {
	if de := classifyDiagnosticDialError(errors.New("unrelated message mentioning trusted-device")); de.Code != "invalid_target" {
		t.Fatalf("unrelated error classified as %q", de.Code)
	}
	if de := classifyDiagnosticDialError(hbb.NewTrustedDeviceError("trusted_device_unsupported", "trusted-device unsupported")); de.Code != "trusted_device_unsupported" {
		t.Fatalf("typed trusted error classified as %q", de.Code)
	}
	if de := classifyDiagnosticDialError(errTrustedDeviceDirectUnsupported); de.Code != "trusted_device_unsupported" {
		t.Fatalf("direct-IP trusted sentinel classified as %q", de.Code)
	}
	if de := classifyDiagnosticDialError(policyErrorf("policy: denied")); de.Code != "policy_denied" {
		t.Fatalf("policy error classified as %q", de.Code)
	}
}

func TestTrustedDeviceCLIScopeMismatchIdentityChangeOmitsToken(t *testing.T) {
	setupExecTestEnv(t)
	token := extraTrustedToken()
	encrypted, err := hbb.EncryptTrustedDeviceToken(token)
	if err != nil {
		t.Fatal(err)
	}
	mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
		if !login.GetTrustedDeviceV2Supported() || len(login.GetTrustedDeviceV2Token()) != 0 || len(login.GetHwid()) != 0 {
			return errors.New("identity-mismatched token was sent")
		}
		return statusWritePeerMsg(sc, trustedPeerSuccess(nil, true))
	})
	cfg := mock.config("pw")
	cfg.SetTrustedDevice("123456789", encrypted, hbb.TrustedDeviceScope(mock.rvAddr, bytes.Repeat([]byte{0x99}, 32)))
	configPath := setupExecTestEnv(t)
	saveExecTestConfig(t, cfg)
	before := readFileString(t, configPath)
	out, err := runCLI(t, "doctor", "123456789", "--relay", "--timeout", "2s")
	if err != nil {
		t.Fatalf("scope mismatch doctor failed: %v\n%s", err, out)
	}
	if readFileString(t, configPath) != before {
		t.Fatal("scope mismatch changed config")
	}
}

func TestTrustedDeviceCLIServerErrorClearsTokenWithTrustDevice(t *testing.T) {
	setupExecTestEnv(t)
	oldToken := trustedToken(0x41)
	encrypted, err := hbb.EncryptTrustedDeviceToken(oldToken)
	if err != nil {
		t.Fatal(err)
	}
	mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
		if !bytes.Equal(login.GetTrustedDeviceV2Token(), oldToken) {
			return errors.New("stale token not sent")
		}
		return statusWritePeerMsg(sc, trustedPeerError("Trusted-device credential expired or was revoked; reconnect and authenticate again", true))
	})
	cfg := mock.config("pw")
	cfg.SetTrustedDevice("123456789", encrypted, mock.scope())
	saveExecTestConfig(t, cfg)

	out, err := runCLI(t, "doctor", "123456789", "--relay", "--timeout", "2s")
	if err == nil || !strings.Contains(err.Error(), "Trusted-device credential expired or was revoked") && !strings.Contains(err.Error(), "expired or was revoked") {
		t.Fatalf("doctor server error = %v out=%q", err, out)
	}
	cfgAfter, loadErr := config.Load()
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if got, _, ok := cfgAfter.TrustedDevice("123456789"); !ok || got != encrypted {
		t.Fatal("read-only doctor cleared server-rejected token")
	}

	out, err = runCLI(t, "doctor", "123456789", "--trust-device", "--relay", "--timeout", "2s")
	var de *hbb.DiagnosticError
	if !errors.As(err, &de) || de.Code != "trusted_device_rejected" {
		t.Fatalf("explicit trust-device server error = %T %v out=%q", err, err, out)
	}
	cfgAfter, loadErr = config.Load()
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if _, _, ok := cfgAfter.TrustedDevice("123456789"); ok {
		t.Fatal("explicit --trust-device did not clear server-rejected token")
	}
}

func TestAuthTrustAndForgetConnectFlagAndStrayScope(t *testing.T) {
	t.Setenv("RDC_DEBUG", "")
	t.Run("auth trust uses -c", func(t *testing.T) {
		setupExecTestEnv(t)
		token := trustedToken(0x89)
		mock := newTrustedCLIMock(t, "123456789", trustedEnrollHandler(token))
		saveExecTestConfig(t, mock.config("pw"))
		out, err := runCLI(t, "-c", "123456789", "auth", "trust", "--otp", "012345", "--relay", "--timeout", "2s")
		if err != nil {
			t.Fatalf("auth trust -c failed: %v\n%s", err, out)
		}
		if !strings.Contains(out, "trusted device saved for 123456789") {
			t.Fatalf("auth trust -c output = %q", out)
		}
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		stored, scope, ok := cfg.TrustedDevice("123456789")
		if !ok || scope != mock.scope() {
			t.Fatalf("auth trust -c did not save token: %q %q %v", stored, scope, ok)
		}
	})
	t.Run("auth trust rejects redundant flag before dialing", func(t *testing.T) {
		setupExecTestEnv(t)
		mock := newTrustedCLIMock(t, "123456789", trustedEnrollHandler(trustedToken(0x8a)))
		saveExecTestConfig(t, mock.config("pw"))
		before := readFileString(t, config.Path())
		out, err := runCLI(t, "auth", "trust", "123456789", "--trust-device", "--otp", "012345", "--relay", "--timeout", "2s")
		var usage *UsageError
		if !errors.As(err, &usage) || statusExitCode(err) != 2 || !strings.Contains(err.Error(), "--trust-device") {
			t.Fatalf("auth trust --trust-device = %T %v out=%q, want usage error", err, err, out)
		}
		if mock.conns.Load() != 0 {
			t.Fatal("redundant auth trust flag dialed peer")
		}
		if readFileString(t, config.Path()) != before {
			t.Fatal("redundant auth trust flag changed config")
		}
	})
	t.Run("auth forget uses -c and clears stray scope", func(t *testing.T) {
		setupExecTestEnv(t)
		cfg := &config.Config{
			Server: "srv.example",
			Peers: map[string]config.Peer{
				"123456789": {Name: "home", Password: "pw", TrustedDeviceScope: "v2|srv.example:21116|stray"},
			},
		}
		saveExecTestConfig(t, cfg)
		out, err := runCLI(t, "-c", "123456789", "auth", "forget", "--json")
		if err != nil {
			t.Fatalf("auth forget -c failed: %v\n%s", err, out)
		}
		loaded, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		peer := loaded.Peers["123456789"]
		if peer.TrustedDeviceToken != "" || peer.TrustedDeviceScope != "" {
			t.Fatalf("auth forget left stray credential: %+v", peer)
		}
		if !strings.Contains(out, `"trusted_device_saved":false`) || !strings.Contains(out, `"peer_id":"123456789"`) {
			t.Fatalf("auth forget -c JSON = %q", out)
		}
		again, err := runCLI(t, "auth", "forget", "123456789")
		if err != nil || !strings.Contains(again, "no trusted device stored for 123456789") {
			t.Fatalf("second auth forget = %q err=%v", again, err)
		}
	})
}
