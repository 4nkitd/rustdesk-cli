package hbb

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

var trustedTestIdentity = bytes.Repeat([]byte{0x42}, 32)

func trustedTestServer() string { return "Trusted.Example:21116" }

func trustedTestScope() string {
	return TrustedDeviceScope(trustedTestServer(), trustedTestIdentity)
}

func trustedTestToken(fill byte) []byte {
	token := make([]byte, 32)
	for i := range token {
		token[i] = fill + byte(i)
	}
	return token
}

func trustedResponseSuccess(token []byte, supported bool) *pb.Message {
	lr := &pb.LoginResponse{
		Union:                    &pb.LoginResponse_PeerInfo{PeerInfo: &pb.PeerInfo{Version: "1.5.1"}},
		TrustedDeviceV2Supported: supported,
		TrustedDeviceV2Token:     token,
	}
	return &pb.Message{Union: &pb.Message_LoginResponse{LoginResponse: lr}}
}

func trustedResponseError(message string, supported bool) *pb.Message {
	return &pb.Message{Union: &pb.Message_LoginResponse{LoginResponse: &pb.LoginResponse{
		Union: &pb.LoginResponse_Error{Error: message}, TrustedDeviceV2Supported: supported,
	}}}
}

func runTrustedLoginMock(t *testing.T, opts DialOpts, newConn func(*Conn), script func(*SecureConn) error) (*Conn, *pb.PeerInfo, error) {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	client, peer := NewSecureConn(a), NewSecureConn(b)
	key := [32]byte{7, 8, 9}
	if opts.Yes {
		client.SetKey(key)
	}
	peer.SetKey(key)
	if err := b.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		if err := script(peer); err != nil {
			done <- err
			b.Close()
			return
		}
		if _, err := readProtoMessage(peer); err == nil {
			done <- errors.New("unexpected extra login or OTP submission")
			return
		}
		done <- nil
	}()
	c := &Conn{sc: client, peerID: "peer", opts: opts, peerIdentityKey: trustedTestIdentity}
	if newConn != nil {
		newConn(c)
	}
	pi, err := c.Login(LoginDefault, LoginSpec{})
	c.Close()
	if scriptErr := <-done; scriptErr != nil {
		t.Error(scriptErr)
	}
	return c, pi, err
}

func TestTrustedDeviceTokenCrypto(t *testing.T) {
	machine := []byte("trusted-machine-id")
	token := trustedTestToken(1)
	encoded, err := encryptTrustedDeviceToken(token, machine)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(encoded, "00") {
		t.Fatal("encrypted token missing 00 prefix")
	}
	payload, err := base64.StdEncoding.DecodeString(encoded[2:])
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) != 1+24+32+16 || payload[0] != 1 {
		t.Fatalf("unexpected payload format length=%d marker=%d", len(payload), payload[0])
	}
	if bytes.Contains(payload, token) {
		t.Fatal("encrypted blob contains plaintext token")
	}
	got, err := decryptTrustedDeviceToken(encoded, machine)
	if err != nil || !bytes.Equal(got, token) {
		t.Fatalf("round trip = %x, %v", got, err)
	}
	if _, err := decryptTrustedDeviceToken(encoded, []byte("other-machine")); err == nil {
		t.Fatal("wrong machine key decrypted token")
	}
	tampered := []byte(encoded)
	tampered[len(tampered)-2] ^= 1
	if _, err := decryptTrustedDeviceToken(string(tampered), machine); err == nil {
		t.Fatal("tampered token decrypted")
	}
	for _, bad := range []string{"", "00", "00!!!", "01" + encoded[2:]} {
		if _, err := decryptTrustedDeviceToken(bad, machine); err == nil {
			t.Fatalf("malformed blob %q accepted", bad)
		}
	}
	if _, err := encryptTrustedDeviceToken(token[:31], machine); err == nil {
		t.Fatal("short token encrypted")
	}
	if _, err := encryptTrustedDeviceToken(token, nil); err == nil {
		t.Fatal("empty machine key accepted")
	}

	old := trustedDeviceMachineID
	t.Cleanup(func() { trustedDeviceMachineID = old })
	trustedDeviceMachineID = func() []byte { return machine }
	exported, err := EncryptTrustedDeviceToken(token)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecryptTrustedDeviceToken(exported)
	if err != nil || !bytes.Equal(decoded, token) {
		t.Fatalf("exported helpers = %x, %v", decoded, err)
	}
}

func TestTrustedDeviceScopeCanonical(t *testing.T) {
	a := TrustedDeviceScope("SRV.Example", trustedTestIdentity)
	b := TrustedDeviceScope("srv.example:21116", trustedTestIdentity)
	if a == "" || a != b || !strings.HasPrefix(a, "v2|srv.example:21116|") {
		t.Fatalf("scope normalization failed: %q vs %q", a, b)
	}
	if got := TrustedDeviceScope("", trustedTestIdentity); !strings.HasPrefix(got, "v2|"+DefaultRendezvousServer+"|") {
		t.Fatalf("empty server scope = %q", got)
	}
	if got := TrustedDeviceScope("srv.example", nil); got != "" {
		t.Fatalf("scope without identity = %q", got)
	}
	other := bytes.Clone(trustedTestIdentity)
	other[0] ^= 1
	if a == TrustedDeviceScope("srv.example", other) {
		t.Fatal("scope ignored peer identity key")
	}
}

func TestTrustedDeviceHandshakeCapturesIdentityKey(t *testing.T) {
	serverPub, serverPriv, _ := ed25519.GenerateKey(rand.Reader)
	peerPub, peerPriv, _ := ed25519.GenerateKey(rand.Reader)
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	signed := mustSignIDPk(t, serverPriv, "peer", peerPub)
	sid := mustSignIDPk(t, peerPriv, "peer", kp.Pub)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = b.SetDeadline(time.Now().Add(2 * time.Second))
	done := make(chan error, 1)
	go func() {
		sc := NewSecureConn(b)
		if err := writeProtoMessage(sc, &pb.Message{Union: &pb.Message_SignedId{SignedId: &pb.SignedId{Id: sid}}}); err != nil {
			done <- err
			return
		}
		if _, err := readProtoMessage(sc); err != nil {
			done <- err
			return
		}
		done <- nil
	}()
	c := &Conn{sc: NewSecureConn(a), peerID: "peer", opts: DialOpts{Server: "srv.example", Timeout: time.Second}}
	if err := c.secureHandshake(signed, base64.StdEncoding.EncodeToString(serverPub)); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.peerIdentityKey, peerPub) {
		t.Fatal("verified peer signing key was not captured")
	}
	if got := TrustedDeviceScope(c.opts.Server, c.peerIdentityKey); got != TrustedDeviceScope("srv.example:21116", peerPub) {
		t.Fatalf("live scope = %q", got)
	}
}

func TestTrustedDeviceEnrollmentFlow(t *testing.T) {
	token := trustedTestToken(9)
	scope := trustedTestScope()
	otp := "012345"
	opts := DialOpts{
		Server: trustedTestServer(), Password: "password", OTP: otp, Yes: true, Timeout: time.Second,
		TrustDevice: true,
	}
	var savedToken []byte
	var savedScope string
	opts.OnTrustedDeviceToken = func(token []byte, scope string) error {
		savedToken = bytes.Clone(token)
		savedScope = scope
		return nil
	}
	_, pi, err := runTrustedLoginMock(t, opts, nil, func(sc *SecureConn) error {
		if err := writeProtoMessage(sc, auth2FAHash("challenge")); err != nil {
			return err
		}
		msg, err := readProtoMessage(sc)
		if err != nil {
			return err
		}
		lr := msg.GetLoginRequest()
		if lr == nil || !lr.GetTrustedDeviceV2Supported() || len(lr.GetTrustedDeviceV2Token()) != 0 || len(lr.GetHwid()) != 0 {
			return errors.New("login request did not advertise eligible v2 support without a token")
		}
		if err := writeProtoMessage(sc, trustedResponseError("2FA Required", true)); err != nil {
			return err
		}
		msg, err = readProtoMessage(sc)
		if err != nil {
			return err
		}
		auth := msg.GetAuth_2Fa()
		if auth == nil || auth.GetCode() != otp || !auth.GetTrustThisDevice() || len(auth.GetHwid()) != 0 {
			return errors.New("Auth2FA did not request trusted-device enrollment correctly")
		}
		return writeProtoMessage(sc, trustedResponseSuccess(token, true))
	})
	if err != nil || pi.GetVersion() != "1.5.1" {
		t.Fatalf("enrollment login failed: %v", err)
	}
	if !bytes.Equal(savedToken, token) || savedScope != scope {
		t.Fatalf("saved token/scope mismatch: %x %q", savedToken, savedScope)
	}
}

func TestTrustedDeviceReuseSkipsOTP(t *testing.T) {
	token := trustedTestToken(3)
	opts := DialOpts{
		Server: trustedTestServer(), Password: "password", Yes: true, Timeout: time.Second,
		TrustedDeviceToken: token, TrustedDeviceScope: trustedTestScope(),
		OnTrustedDeviceToken: func([]byte, string) error {
			t.Error("reuse issued a new token callback")
			return nil
		},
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
		if lr == nil || !lr.GetTrustedDeviceV2Supported() || !bytes.Equal(lr.GetTrustedDeviceV2Token(), token) || len(lr.GetHwid()) != 0 {
			return errors.New("stored trusted-device token was not reused")
		}
		return writeProtoMessage(sc, trustedResponseSuccess(nil, true))
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestTrustedDeviceTokenOmittedWithoutPasswordOrScopeMatch(t *testing.T) {
	token := trustedTestToken(4)
	for _, tc := range []struct {
		name   string
		opts   DialOpts
		accept func(*pb.LoginRequest) bool
	}{
		{
			name: "empty password",
			opts: DialOpts{Server: trustedTestServer(), Yes: true, Timeout: time.Second, Password: "", TrustedDeviceToken: token, TrustedDeviceScope: trustedTestScope()},
			accept: func(lr *pb.LoginRequest) bool {
				return lr.GetTrustedDeviceV2Supported() && len(lr.GetTrustedDeviceV2Token()) == 0 && len(lr.GetPassword()) == 0
			},
		},
		{
			name: "scope mismatch",
			opts: DialOpts{Server: trustedTestServer(), Yes: true, Timeout: time.Second, Password: "password", TrustedDeviceToken: token, TrustedDeviceScope: "v2|other:21116|deadbeef"},
			accept: func(lr *pb.LoginRequest) bool {
				return lr.GetTrustedDeviceV2Supported() && len(lr.GetTrustedDeviceV2Token()) == 0
			},
		},
		{
			name: "wrong token length",
			opts: DialOpts{Server: trustedTestServer(), Yes: true, Timeout: time.Second, Password: "password", TrustedDeviceToken: token[:31], TrustedDeviceScope: trustedTestScope()},
			accept: func(lr *pb.LoginRequest) bool {
				return lr.GetTrustedDeviceV2Supported() && len(lr.GetTrustedDeviceV2Token()) == 0
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := runTrustedLoginMock(t, tc.opts, nil, func(sc *SecureConn) error {
				if err := writeProtoMessage(sc, auth2FAHash("challenge")); err != nil {
					return err
				}
				msg, err := readProtoMessage(sc)
				if err != nil {
					return err
				}
				lr := msg.GetLoginRequest()
				if lr == nil || !tc.accept(lr) || len(lr.GetHwid()) != 0 {
					return errors.New("login request did not follow trusted-device token rules")
				}
				return writeProtoMessage(sc, trustedResponseSuccess(nil, true))
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTrustedDeviceRejectedTokenFallbackAndRotation(t *testing.T) {
	oldToken := trustedTestToken(1)
	newToken := trustedTestToken(99)
	scope := trustedTestScope()
	for _, tc := range []struct {
		name         string
		otp          string
		trustDevice  bool
		wantTrust    bool
		wantNewToken bool
	}{
		{"rejected without otp", "", false, false, false},
		{"fallback with otp", "012345", false, false, false},
		{"reenroll with otp", "012345", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := DialOpts{
				Server: trustedTestServer(), Password: "password", OTP: tc.otp, Yes: true, Timeout: time.Second,
				TrustDevice: tc.trustDevice, TrustedDeviceToken: oldToken, TrustedDeviceScope: scope,
			}
			var rejected []string
			var saved []byte
			opts.OnTrustedDeviceRejected = func(scope string) error {
				rejected = append(rejected, scope)
				return nil
			}
			opts.OnTrustedDeviceToken = func(token []byte, _ string) error {
				saved = bytes.Clone(token)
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
				if lr == nil || !bytes.Equal(lr.GetTrustedDeviceV2Token(), oldToken) || !lr.GetTrustedDeviceV2Supported() {
					return errors.New("stale token was not sent for rejection test")
				}
				if err := writeProtoMessage(sc, trustedResponseError("2FA Required", true)); err != nil {
					return err
				}
				if tc.otp == "" {
					return nil
				}
				msg, err = readProtoMessage(sc)
				if err != nil {
					return err
				}
				auth := msg.GetAuth_2Fa()
				if auth == nil || auth.GetCode() != tc.otp || auth.GetTrustThisDevice() != tc.wantTrust || len(auth.GetHwid()) != 0 {
					return errors.New("fallback Auth2FA did not match request")
				}
				if tc.wantNewToken {
					return writeProtoMessage(sc, trustedResponseSuccess(newToken, true))
				}
				return writeProtoMessage(sc, trustedResponseSuccess(nil, false))
			})
			if len(rejected) != 1 || rejected[0] != scope {
				t.Fatalf("stale rejection callbacks = %v", rejected)
			}
			if tc.otp == "" {
				if err == nil || !strings.Contains(err.Error(), "--otp") || !strings.Contains(err.Error(), "RDC_OTP") || !strings.Contains(err.Error(), "--trust-device") {
					t.Fatalf("missing OTP fallback hint: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if tc.wantNewToken {
				if !bytes.Equal(saved, newToken) {
					t.Fatalf("rotated token not saved: %x", saved)
				}
			} else if len(saved) != 0 {
				t.Fatalf("unexpected token saved: %x", saved)
			}
		})
	}
}

func TestTrustedDeviceEnrollmentRequiresSaveCallback(t *testing.T) {
	token := trustedTestToken(41)
	opts := DialOpts{Server: trustedTestServer(), Password: "password", OTP: "012345", Yes: true, Timeout: time.Second, TrustDevice: true}
	_, _, err := runTrustedLoginMock(t, opts, nil, func(sc *SecureConn) error {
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
	if err == nil || err.Error() != "hbb: could not store the trusted-device credential" ||
		trustedDeviceErrorCode(err) != "trusted_device_save_failed" {
		t.Fatalf("nil save callback error = %v code=%q", err, trustedDeviceErrorCode(err))
	}
}

func TestTrustedDeviceSkippedNotCalledOnTokenReuse(t *testing.T) {
	token := trustedTestToken(43)
	skipped := 0
	opts := DialOpts{
		Server: trustedTestServer(), Password: "password", Yes: true, Timeout: time.Second,
		TrustDevice: true, TrustedDeviceToken: token, TrustedDeviceScope: trustedTestScope(),
		OnTrustedDeviceSkipped: func() { skipped++ },
		OnTrustedDeviceToken:   func([]byte, string) error { t.Error("reuse issued a token"); return nil },
	}
	_, _, err := runTrustedLoginMock(t, opts, nil, func(sc *SecureConn) error {
		if err := writeProtoMessage(sc, auth2FAHash("challenge")); err != nil {
			return err
		}
		msg, err := readProtoMessage(sc)
		if err != nil {
			return err
		}
		if !bytes.Equal(msg.GetLoginRequest().GetTrustedDeviceV2Token(), token) {
			return errors.New("reuse did not send stored token")
		}
		return writeProtoMessage(sc, trustedResponseSuccess(nil, true))
	})
	if err != nil || skipped != 0 {
		t.Fatalf("err=%v skipped=%d", err, skipped)
	}
}

func TestTrustedDeviceProbeMappingAndRateLimit(t *testing.T) {
	t.Setenv("RDC_DEBUG", "")
	t.Run("direct trust probe unsupported", func(t *testing.T) {
		result := Probe(DialOpts{PeerID: "127.0.0.1:21118", Yes: true, TrustDevice: true, Timeout: time.Second})
		if result.OK || result.Stage != "connect" || result.Error == nil ||
			result.Error.Code != "trusted_device_unsupported" ||
			!strings.Contains(result.Error.Message, "trusted-device") {
			t.Fatalf("direct trust probe = %+v", result)
		}
	})
	for _, tc := range []struct {
		name, message, wantMessage string
	}{
		{"rate limit later", "Too many wrong attempts", "too many wrong login attempts; try again later"},
		{"rate limit minute", "Please try 1 minute later", "too many wrong login attempts; please try again in 1 minute"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer server.Close()
			_ = server.SetDeadline(time.Now().Add(2 * time.Second))
			opts := DialOpts{Timeout: time.Second, Yes: true}
			go func() {
				defer server.Close()
				sc := NewSecureConn(server)
				_ = writeProtoMessage(sc, auth2FAHash("challenge"))
				_, _ = readProtoMessage(sc)
				_ = writeProtoMessage(sc, trustedResponseError(tc.message, true))
			}()
			c := &Conn{sc: NewSecureConn(client), peerID: "peer", opts: opts, peerIdentityKey: trustedTestIdentity}
			result := probeWithConnector(opts, func(DialOpts) (*Conn, error) { return c, nil })
			if result.OK || result.Error == nil || result.Error.Stage != "authenticate" ||
				result.Error.Code != "rate_limited" || result.Error.Message != tc.wantMessage {
				t.Fatalf("rate limit probe = %+v", result)
			}
		})
	}
}

func TestTrustedDeviceValidationFailures(t *testing.T) {
	token := trustedTestToken(7)
	otp := "012345"
	t.Run("not remembered", func(t *testing.T) {
		saved := false
		opts := DialOpts{Server: trustedTestServer(), Password: "password", OTP: otp, Yes: true, Timeout: time.Second, TrustDevice: true,
			OnTrustedDeviceToken: func([]byte, string) error { saved = true; return nil }}
		_, _, err := runTrustedLoginMock(t, opts, nil, func(sc *SecureConn) error {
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
			return writeProtoMessage(sc, trustedResponseSuccess(nil, true))
		})
		if err == nil || !strings.Contains(err.Error(), "did not remember this device") || saved {
			t.Fatalf("got err=%v saved=%v", err, saved)
		}
	})
	t.Run("unsolicited token", func(t *testing.T) {
		saved := false
		opts := DialOpts{Server: trustedTestServer(), Password: "password", Yes: true, Timeout: time.Second,
			OnTrustedDeviceToken: func([]byte, string) error { saved = true; return nil }}
		_, _, err := runTrustedLoginMock(t, opts, nil, func(sc *SecureConn) error {
			if err := writeProtoMessage(sc, auth2FAHash("challenge")); err != nil {
				return err
			}
			if _, err := readProtoMessage(sc); err != nil {
				return err
			}
			return writeProtoMessage(sc, trustedResponseSuccess(token, true))
		})
		if err == nil || !strings.Contains(err.Error(), "unsolicited") || saved {
			t.Fatalf("got err=%v saved=%v", err, saved)
		}
	})
	for _, length := range []int{31, 33} {
		t.Run(fmt.Sprintf("wrong issued length %d", length), func(t *testing.T) {
			opts := DialOpts{Server: trustedTestServer(), Password: "password", OTP: otp, Yes: true, Timeout: time.Second, TrustDevice: true,
				OnTrustedDeviceToken: func([]byte, string) error { t.Error("invalid token saved"); return nil }}
			_, _, err := runTrustedLoginMock(t, opts, nil, func(sc *SecureConn) error {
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
				issued := append([]byte(nil), token...)
				if length > len(issued) {
					issued = append(issued, 0)
				} else {
					issued = issued[:length]
				}
				return writeProtoMessage(sc, trustedResponseSuccess(issued, true))
			})
			if err == nil || !strings.Contains(err.Error(), "invalid trusted-device credential") {
				t.Fatalf("length %d: err=%v", length, err)
			}
		})
	}
	t.Run("save callback failure", func(t *testing.T) {
		opts := DialOpts{Server: trustedTestServer(), Password: "password", OTP: otp, Yes: true, Timeout: time.Second, TrustDevice: true,
			OnTrustedDeviceToken: func([]byte, string) error { return errors.New("save-canary") }}
		_, _, err := runTrustedLoginMock(t, opts, nil, func(sc *SecureConn) error {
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
		if err == nil || !strings.Contains(err.Error(), "could not store") || strings.Contains(err.Error(), "save-canary") {
			t.Fatalf("unexpected save error: %v", err)
		}
	})
	t.Run("stale clear callback failure", func(t *testing.T) {
		opts := DialOpts{Server: trustedTestServer(), Password: "password", Yes: true, Timeout: time.Second,
			TrustedDeviceToken: token, TrustedDeviceScope: trustedTestScope(),
			OnTrustedDeviceRejected: func(string) error { return errors.New("clear-canary") }}
		_, _, err := runTrustedLoginMock(t, opts, nil, func(sc *SecureConn) error {
			if err := writeProtoMessage(sc, auth2FAHash("challenge")); err != nil {
				return err
			}
			if _, err := readProtoMessage(sc); err != nil {
				return err
			}
			return writeProtoMessage(sc, trustedResponseError("2FA Required", true))
		})
		if err == nil || !strings.Contains(err.Error(), "could not clear") || strings.Contains(err.Error(), "could not store") ||
			strings.Contains(err.Error(), "clear-canary") || trustedDeviceErrorCode(err) != "trusted_device_clear_failed" {
			t.Fatalf("unexpected stale clear error: %v code=%q", err, trustedDeviceErrorCode(err))
		}
	})
}

func TestTrustedDeviceWrongCodeAndUnsupportedPeer(t *testing.T) {
	t.Run("wrong code with trust", func(t *testing.T) {
		saved := false
		opts := DialOpts{Server: trustedTestServer(), Password: "password", OTP: "012345", Yes: true, Timeout: time.Second, TrustDevice: true,
			OnTrustedDeviceToken: func([]byte, string) error { saved = true; return nil }}
		_, _, err := runTrustedLoginMock(t, opts, nil, func(sc *SecureConn) error {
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
			return writeProtoMessage(sc, trustedResponseError("Wrong 2FA Code", true))
		})
		if err == nil || !strings.Contains(err.Error(), "peer rejected 2FA code") || !strings.Contains(err.Error(), "--trust-device") || saved {
			t.Fatalf("got err=%v saved=%v", err, saved)
		}
	})
	t.Run("unsupported peer", func(t *testing.T) {
		opts := DialOpts{Server: trustedTestServer(), Password: "password", OTP: "012345", Yes: true, Timeout: time.Second, TrustDevice: true}
		_, _, err := runTrustedLoginMock(t, opts, nil, func(sc *SecureConn) error {
			if err := writeProtoMessage(sc, auth2FAHash("challenge")); err != nil {
				return err
			}
			msg, err := readProtoMessage(sc)
			if err != nil {
				return err
			}
			if !msg.GetLoginRequest().GetTrustedDeviceV2Supported() {
				return errors.New("eligible client did not advertise v2 support")
			}
			return writeProtoMessage(sc, trustedResponseError("2FA Required", false))
		})
		if err == nil || !strings.Contains(err.Error(), "does not support trusted-device") {
			t.Fatalf("got err=%v", err)
		}
	})
}

func TestTrustedDeviceSkippedWithoutTwoFactor(t *testing.T) {
	skipped := 0
	opts := DialOpts{Server: trustedTestServer(), Password: "password", OTP: "012345", Yes: true, Timeout: time.Second, TrustDevice: true,
		OnTrustedDeviceSkipped: func() { skipped++ },
		OnTrustedDeviceToken:   func([]byte, string) error { t.Error("token saved without enrollment"); return nil }}
	_, _, err := runTrustedLoginMock(t, opts, nil, func(sc *SecureConn) error {
		if err := writeProtoMessage(sc, auth2FAHash("challenge")); err != nil {
			return err
		}
		if _, err := readProtoMessage(sc); err != nil {
			return err
		}
		return writeProtoMessage(sc, trustedResponseSuccess(nil, false))
	})
	if err != nil || skipped != 1 {
		t.Fatalf("err=%v skipped=%d", err, skipped)
	}
}

func TestTrustedDeviceUnsecuredAndDirectNeverAdvertiseOrSend(t *testing.T) {
	token := trustedTestToken(5)
	for _, tc := range []struct {
		name     string
		peerID   string
		secured  bool
		identity []byte
	}{
		{"unsecured", "peer", false, trustedTestIdentity},
		{"unsigned secured", "peer", true, nil},
		{"direct IP even if secured", "127.0.0.1:21118", true, trustedTestIdentity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			client, peer := NewSecureConn(a), NewSecureConn(b)
			key := [32]byte{1, 2, 3}
			if tc.secured {
				client.SetKey(key)
				peer.SetKey(key)
			}
			_ = b.SetDeadline(time.Now().Add(2 * time.Second))
			done := make(chan error, 1)
			go func() {
				if err := writeProtoMessage(peer, auth2FAHash("challenge")); err != nil {
					done <- err
					return
				}
				msg, err := readProtoMessage(peer)
				if err != nil {
					done <- err
					return
				}
				lr := msg.GetLoginRequest()
				if lr == nil || lr.GetTrustedDeviceV2Supported() || len(lr.GetTrustedDeviceV2Token()) != 0 || len(lr.GetHwid()) != 0 {
					done <- errors.New("ineligible connection sent trusted-device fields")
					return
				}
				done <- writeProtoMessage(peer, trustedResponseSuccess(nil, false))
			}()
			c := &Conn{sc: client, peerID: tc.peerID, peerIdentityKey: tc.identity,
				opts: DialOpts{Server: trustedTestServer(), Password: "password", Yes: true, Timeout: time.Second,
					TrustedDeviceToken: token, TrustedDeviceScope: trustedTestScope()}}
			if _, err := c.Login(LoginDefault, LoginSpec{}); err != nil {
				t.Fatal(err)
			}
			c.Close()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("direct trust request rejected before dial", func(t *testing.T) {
		_, err := Connect(DialOpts{PeerID: "127.0.0.1:21118", Yes: true, TrustDevice: true})
		if err == nil || !strings.Contains(err.Error(), "trusted-device") || !strings.Contains(err.Error(), "direct-IP") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("unsecured trust request rejected before login request", func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		peer := NewSecureConn(b)
		_ = b.SetDeadline(time.Now().Add(2 * time.Second))
		done := make(chan bool, 1)
		go func() {
			if err := writeProtoMessage(peer, auth2FAHash("challenge")); err != nil {
				done <- false
				return
			}
			_, err := readProtoMessage(peer)
			done <- err == nil
		}()
		c := &Conn{sc: NewSecureConn(a), peerID: "peer", opts: DialOpts{Password: "password", Yes: true, TrustDevice: true, Timeout: time.Second}}
		_, err := c.Login(LoginDefault, LoginSpec{})
		c.Close()
		if err == nil || !strings.Contains(err.Error(), "authenticated encrypted connection") {
			t.Fatalf("got %v", err)
		}
		if <-done {
			t.Fatal("rejected trust request sent a login message")
		}
	})
}

func TestTrustedDeviceServerErrorMapping(t *testing.T) {
	token := trustedTestToken(11)
	canary := "server-reflection-canary " + hex.EncodeToString(token)
	for message, want := range trustedDeviceServerErrors {
		t.Run(message, func(t *testing.T) {
			c := &Conn{opts: DialOpts{TrustedDeviceToken: token}}
			err := c.HandleLoginError(message)
			if err == nil || err.Error() != want || trustedDeviceErrorCode(err) != "trusted_device_rejected" {
				t.Fatalf("got %v code=%q want %q", err, trustedDeviceErrorCode(err), want)
			}
		})
	}
	for _, tc := range []struct{ message, want string }{
		{"Online", "hbb: peer is online"},
		{"Too many wrong attempts", "hbb: too many wrong login attempts; try again later"},
		{"Please try 1 minute later", "hbb: too many wrong login attempts; please try again in 1 minute"},
		{canary, "hbb: peer rejected login"},
	} {
		c := &Conn{opts: DialOpts{TrustedDeviceToken: token}}
		err := c.HandleLoginError(tc.message)
		if err == nil || err.Error() != tc.want || strings.Contains(err.Error(), "canary") {
			t.Fatalf("%q => %v, want %q", tc.message, err, tc.want)
		}
	}
}

func TestTrustedDeviceRedaction(t *testing.T) {
	token := trustedTestToken(23)
	hexToken := hex.EncodeToString(token)
	base64Token := base64.StdEncoding.EncodeToString(token)
	raw := string(token)
	reflection := strings.Join([]string{raw, hexToken, base64Token, strings.ToUpper(hexToken)}, " | ")
	opts := DialOpts{
		Password: "trusted-password-canary", Token: "trusted-token-canary", Key: "trusted-key-canary", OTP: "654321",
		TrustedDeviceToken: token,
	}
	c := &Conn{opts: opts}
	for name, got := range map[string]string{
		"PeerText":  c.PeerText(reflection),
		"PeerError": c.PeerError(reflection).Error(),
	} {
		for _, secret := range []string{raw, hexToken, strings.ToUpper(hexToken), base64Token} {
			if strings.Contains(got, secret) {
				t.Fatalf("%s leaked trusted-device token form: %q", name, got)
			}
		}
	}
	if got := diagnosticText(reflection, opts); got == nil || strings.Contains(*got, hexToken) || strings.Contains(*got, base64Token) {
		t.Fatalf("diagnosticText leaked token: %v", got)
	}
	debugText := sanitizePeerText(reflection, dialSecretForms(opts)...)
	if strings.Contains(debugText, hexToken) || strings.Contains(debugText, base64Token) {
		t.Fatalf("debug sanitize leaked token: %q", debugText)
	}
}

func TestTrustedDeviceDiagnosticsParity(t *testing.T) {
	t.Setenv("RDC_DEBUG", "")
	token := trustedTestToken(17)
	saved := false
	opts := DialOpts{
		Server: trustedTestServer(), Password: "password", OTP: "012345", Yes: true, Timeout: time.Second,
		TrustDevice: true,
		OnTrustedDeviceToken: func(got []byte, scope string) error {
			saved = bytes.Equal(got, token) && scope == trustedTestScope()
			return nil
		},
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	client, peer := NewSecureConn(a), NewSecureConn(b)
	key := [32]byte{4, 4, 4}
	client.SetKey(key)
	peer.SetKey(key)
	_ = b.SetDeadline(time.Now().Add(2 * time.Second))
	scriptDone := make(chan error, 1)
	go func() {
		defer b.Close()
		if err := writeProtoMessage(peer, auth2FAHash("challenge")); err != nil {
			scriptDone <- err
			return
		}
		msg, err := readProtoMessage(peer)
		if err != nil {
			scriptDone <- err
			return
		}
		lr := msg.GetLoginRequest()
		if lr == nil || !lr.GetTrustedDeviceV2Supported() || len(lr.GetTrustedDeviceV2Token()) != 0 || len(lr.GetHwid()) != 0 {
			scriptDone <- errors.New("diagnostics login did not advertise v2 support")
			return
		}
		if err := writeProtoMessage(peer, trustedResponseError("2FA Required", true)); err != nil {
			scriptDone <- err
			return
		}
		msg, err = readProtoMessage(peer)
		if err != nil {
			scriptDone <- err
			return
		}
		auth := msg.GetAuth_2Fa()
		if auth == nil || auth.GetCode() != "012345" || !auth.GetTrustThisDevice() || len(auth.GetHwid()) != 0 {
			scriptDone <- errors.New("diagnostics did not request enrollment")
			return
		}
		scriptDone <- writeProtoMessage(peer, trustedResponseSuccess(token, true))
	}()
	c := &Conn{sc: client, peerID: "peer", opts: opts, peerIdentityKey: trustedTestIdentity}
	result := probeWithConnector(opts, func(DialOpts) (*Conn, error) { return c, nil })
	if err := <-scriptDone; err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.Error != nil || !saved {
		t.Fatalf("diagnostics enrollment failed: %+v saved=%v", result, saved)
	}
	if strings.Contains(result.ErrorString(), hex.EncodeToString(token)) {
		t.Fatal("diagnostics error leaked token")
	}
}

func (d Diagnostics) ErrorString() string {
	if d.Error == nil {
		return ""
	}
	return d.Error.Code + " " + d.Error.Message
}

func TestTrustedDeviceDiagnosticsCallbackFailure(t *testing.T) {
	t.Setenv("RDC_DEBUG", "")
	token := trustedTestToken(19)
	opts := DialOpts{
		Server: trustedTestServer(), Password: "password", OTP: "012345", Yes: true, Timeout: time.Second,
		TrustDevice: true,
		OnTrustedDeviceToken: func([]byte, string) error {
			return errors.New("diagnostic-save-canary")
		},
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	client, peer := NewSecureConn(a), NewSecureConn(b)
	key := [32]byte{5, 5, 5}
	client.SetKey(key)
	peer.SetKey(key)
	_ = b.SetDeadline(time.Now().Add(2 * time.Second))
	go func() {
		defer b.Close()
		_ = writeProtoMessage(peer, auth2FAHash("challenge"))
		_, _ = readProtoMessage(peer)
		_ = writeProtoMessage(peer, trustedResponseError("2FA Required", true))
		_, _ = readProtoMessage(peer)
		_ = writeProtoMessage(peer, trustedResponseSuccess(token, true))
	}()
	c := &Conn{sc: client, peerID: "peer", opts: opts, peerIdentityKey: trustedTestIdentity}
	result := probeWithConnector(opts, func(DialOpts) (*Conn, error) { return c, nil })
	if result.OK || result.Error == nil || result.Error.Code != "trusted_device_save_failed" || strings.Contains(result.Error.Message, "canary") {
		t.Fatalf("unexpected diagnostics failure: %+v", result)
	}
}

func TestTrustedDeviceClipboardParity(t *testing.T) {
	token := trustedTestToken(31)
	saved := false
	opts := DialOpts{
		Server: trustedTestServer(), Password: "password", OTP: "012345", Yes: true, Timeout: time.Second,
		TrustDevice: true,
		OnTrustedDeviceToken: func(got []byte, scope string) error {
			saved = bytes.Equal(got, token) && scope == trustedTestScope()
			return nil
		},
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	client, peer := NewSecureConn(a), NewSecureConn(b)
	key := [32]byte{6, 6, 6}
	client.SetKey(key)
	peer.SetKey(key)
	_ = b.SetDeadline(time.Now().Add(2 * time.Second))
	done := make(chan error, 1)
	go func() {
		defer b.Close()
		if err := writeProtoMessage(peer, auth2FAHash("challenge")); err != nil {
			done <- err
			return
		}
		msg, err := readProtoMessage(peer)
		if err != nil {
			done <- err
			return
		}
		lr := msg.GetLoginRequest()
		if lr == nil || !lr.GetTrustedDeviceV2Supported() || len(lr.GetTrustedDeviceV2Token()) != 0 || len(lr.GetHwid()) != 0 {
			done <- errors.New("clipboard login did not advertise v2 support")
			return
		}
		if err := writeProtoMessage(peer, trustedResponseError("2FA Required", true)); err != nil {
			done <- err
			return
		}
		msg, err = readProtoMessage(peer)
		if err != nil {
			done <- err
			return
		}
		auth := msg.GetAuth_2Fa()
		if auth == nil || auth.GetCode() != "012345" || !auth.GetTrustThisDevice() || len(auth.GetHwid()) != 0 {
			done <- errors.New("clipboard login did not request enrollment")
			return
		}
		if err := writeProtoMessage(peer, trustedResponseSuccess(token, true)); err != nil {
			done <- err
			return
		}
		msg, err = readProtoMessage(peer)
		if err != nil {
			done <- err
			return
		}
		if msg.GetMisc().GetCaptureDisplays() == nil {
			done <- errors.New("clipboard login did not unsubscribe capture")
			return
		}
		done <- nil
	}()
	c := &Clipboard{
		conn:     &Conn{sc: client, peerID: "peer", opts: opts, peerIdentityKey: trustedTestIdentity},
		timeout:  time.Second,
		allowed:  true,
		keyboard: true,
	}
	if err := c.begin(); err != nil {
		t.Fatal(err)
	}
	if err := c.login(); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !saved {
		t.Fatal("clipboard enrollment did not save token")
	}
}

func TestTrustedDeviceClipboardUnsecuredOmitsFields(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	client, peer := NewSecureConn(a), NewSecureConn(b)
	_ = b.SetDeadline(time.Now().Add(2 * time.Second))
	done := make(chan error, 1)
	go func() {
		if err := writeProtoMessage(peer, auth2FAHash("challenge")); err != nil {
			done <- err
			return
		}
		msg, err := readProtoMessage(peer)
		if err != nil {
			done <- err
			return
		}
		lr := msg.GetLoginRequest()
		if lr == nil || lr.GetTrustedDeviceV2Supported() || len(lr.GetTrustedDeviceV2Token()) != 0 || len(lr.GetHwid()) != 0 {
			done <- errors.New("unsecured clipboard connection sent trusted-device fields")
			return
		}
		if err := writeProtoMessage(peer, trustedResponseSuccess(nil, false)); err != nil {
			done <- err
			return
		}
		_, err = readProtoMessage(peer)
		done <- err
	}()
	c := &Clipboard{
		conn: &Conn{sc: client, peerID: "peer", peerIdentityKey: trustedTestIdentity,
			opts: DialOpts{Password: "password", Yes: true, Timeout: time.Second,
				TrustedDeviceToken: trustedTestToken(2), TrustedDeviceScope: trustedTestScope()}},
		timeout: time.Second, allowed: true, keyboard: true,
	}
	if err := c.begin(); err != nil {
		t.Fatal(err)
	}
	if err := c.login(); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
