package hbb

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"strings"

	"golang.org/x/crypto/nacl/secretbox"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

const trustedDeviceTokenBytes = 32

// trustedDeviceMachineID is a seam for tests; production uses machineUUID.
var trustedDeviceMachineID = machineUUID

type trustedDeviceError struct {
	code    string
	message string
}

func (e *trustedDeviceError) Error() string { return e.message }

func newTrustedDeviceError(code, message string) error {
	return &trustedDeviceError{code: code, message: message}
}

func trustedDeviceErrorCode(err error) string {
	var de *trustedDeviceError
	if errors.As(err, &de) {
		return de.code
	}
	return ""
}

// TrustedDeviceErrorCode returns the classification code for a typed
// trusted-device error, or an empty string for any other error.
func TrustedDeviceErrorCode(err error) string {
	return trustedDeviceErrorCode(err)
}

// IsTrustedDeviceError reports whether err is a typed trusted-device error.
func IsTrustedDeviceError(err error) bool {
	return trustedDeviceErrorCode(err) != ""
}

// NewTrustedDeviceError builds a typed trusted-device error for callers that
// must reject trusted-device operations before dialing.
func NewTrustedDeviceError(code, message string) error {
	return newTrustedDeviceError(code, message)
}

func trustedDeviceDiagnosticMessage(code string) string {
	switch code {
	case "trusted_device_unsupported":
		return "peer does not support trusted-device enrollment"
	case "trusted_device_rejected":
		return "peer rejected the trusted-device credential"
	case "trusted_device_invalid":
		return "peer returned an invalid trusted-device response"
	case "trusted_device_save_failed":
		return "could not store the trusted-device credential"
	case "trusted_device_clear_failed":
		return "could not clear the stale trusted-device credential"
	default:
		return "trusted-device authentication failed"
	}
}

var (
	errTrustedDeviceRequiresSecure = newTrustedDeviceError(
		"trusted_device_unsupported",
		"hbb: trusted-device enrollment requires an authenticated encrypted connection",
	)
	errTrustedDeviceUnsupported = newTrustedDeviceError(
		"trusted_device_unsupported",
		"hbb: peer does not support trusted-device enrollment; it needs RustDesk 1.5.1+ with 2FA and trusted devices enabled",
	)
	errTrustedDeviceRejected = newTrustedDeviceError(
		"trusted_device_rejected",
		"hbb: peer rejected the saved trusted-device credential; supply --otp or RDC_OTP to authenticate again, re-enroll with --trust-device or rdcli auth trust, or remove it with rdcli auth forget",
	)
	errTrustedDeviceNotRemembered = newTrustedDeviceError(
		"trusted_device_invalid",
		"hbb: login succeeded, but the host did not remember this device",
	)
	errTrustedDeviceUnsolicited = newTrustedDeviceError(
		"trusted_device_invalid",
		"hbb: host returned an unsolicited trusted-device credential",
	)
	errTrustedDeviceInvalidToken = newTrustedDeviceError(
		"trusted_device_invalid",
		"hbb: host returned an invalid trusted-device credential",
	)
	errTrustedDeviceSaveFailed = newTrustedDeviceError(
		"trusted_device_save_failed",
		"hbb: could not store the trusted-device credential",
	)
	errTrustedDeviceClearFailed = newTrustedDeviceError(
		"trusted_device_clear_failed",
		"hbb: could not clear the stale trusted-device credential",
	)
)

type rateLimitError struct {
	code    string
	message string
}

func (e *rateLimitError) Error() string { return e.message }

var (
	errPeerRateLimited = &rateLimitError{
		code:    "rate_limited",
		message: "hbb: too many wrong login attempts; try again later",
	}
	errPeerRateLimitedMinute = &rateLimitError{
		code:    "rate_limited",
		message: "hbb: too many wrong login attempts; please try again in 1 minute",
	}
)

func rateLimitDiagnostic(err error) (code, message string, ok bool) {
	var rle *rateLimitError
	if !errors.As(err, &rle) {
		return "", "", false
	}
	return rle.code, strings.TrimPrefix(rle.message, "hbb: "), true
}

// EncryptTrustedDeviceToken seals a 32-byte trusted-device token with the
// local machine key, using the same "00"+base64 secretbox style as saved
// RustDesk secrets.
func EncryptTrustedDeviceToken(token []byte) (string, error) {
	return encryptTrustedDeviceToken(token, trustedDeviceMachineID())
}

func encryptTrustedDeviceToken(token, machineID []byte) (string, error) {
	if len(token) != trustedDeviceTokenBytes {
		return "", errors.New("hbb: invalid trusted-device token length")
	}
	if len(machineID) == 0 {
		return "", errors.New("hbb: machine identifier unavailable for trusted-device encryption")
	}
	var key [32]byte
	copy(key[:], machineID)
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", errors.New("hbb: trusted-device encryption failed")
	}
	payload := make([]byte, 0, 1+len(nonce)+len(token)+secretbox.Overhead)
	payload = append(payload, 1)
	payload = append(payload, nonce[:]...)
	payload = secretbox.Seal(payload, token, &nonce, &key)
	return "00" + base64.StdEncoding.EncodeToString(payload), nil
}

// DecryptTrustedDeviceToken opens a stored trusted-device credential blob.
func DecryptTrustedDeviceToken(encoded string) ([]byte, error) {
	return decryptTrustedDeviceToken(encoded, trustedDeviceMachineID())
}

func decryptTrustedDeviceToken(encoded string, machineID []byte) ([]byte, error) {
	if len(encoded) <= 2 || !strings.HasPrefix(encoded, "00") || len(machineID) == 0 {
		return nil, errors.New("hbb: invalid trusted-device credential blob")
	}
	payload, err := base64.StdEncoding.DecodeString(encoded[2:])
	if err != nil || len(payload) < 1+24+secretbox.Overhead {
		return nil, errors.New("hbb: invalid trusted-device credential blob")
	}
	var key [32]byte
	copy(key[:], machineID)
	if payload[0] != 1 {
		return nil, errors.New("hbb: trusted-device credential decryption failed")
	}
	var nonce [24]byte
	copy(nonce[:], payload[1:25])
	open, ok := secretbox.Open(nil, payload[25:], &nonce, &key)
	if !ok || len(open) != trustedDeviceTokenBytes {
		return nil, errors.New("hbb: trusted-device credential decryption failed")
	}
	return open, nil
}

// TrustedDeviceScope builds the canonical local scope for a v2 credential:
// normalized rendezvous server plus the verified peer identity signing key.
func TrustedDeviceScope(server string, peerIdentityKey []byte) string {
	if len(peerIdentityKey) == 0 {
		return ""
	}
	normalized := normalizeTrustedDeviceServer(server)
	digest := sha256.Sum256(peerIdentityKey)
	return "v2|" + normalized + "|" + hex.EncodeToString(digest[:])
}

func normalizeTrustedDeviceServer(server string) string {
	addr := normalizeRendezvous(server)
	if serverIsWebSocket(addr) {
		return addr
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return strings.ToLower(addr)
	}
	return net.JoinHostPort(strings.ToLower(host), port)
}

// TrustedDeviceTokenSecretForms returns the representations of a trusted-device
// token that redaction logic must remove from output.
func TrustedDeviceTokenSecretForms(token []byte) []string {
	return trustedDeviceTokenSecretForms(token)
}

func trustedDeviceTokenSecretForms(token []byte) []string {
	if len(token) == 0 {
		return nil
	}
	hexToken := hex.EncodeToString(token)
	base64Token := base64.StdEncoding.EncodeToString(token)
	return []string{
		string(token),
		hexToken,
		strings.ToUpper(hexToken),
		base64Token,
		base64.RawStdEncoding.EncodeToString(token),
		base64.URLEncoding.EncodeToString(token),
		base64.RawURLEncoding.EncodeToString(token),
	}
}

func dialSecretForms(opts DialOpts) []string {
	forms := []string{opts.Password, opts.Token, opts.Key, opts.OTP, opts.TrustedDeviceScope}
	return append(forms, trustedDeviceTokenSecretForms(opts.TrustedDeviceToken)...)
}

type trustedDeviceLoginState struct {
	initialized         bool
	eligible            bool
	scope               string
	token               []byte
	tokenSent           bool
	responseSupported   bool
	responseToken       []byte
	trustThisDeviceSent bool
	rejectedNotified    bool
}

func (c *Conn) clearTrustedDeviceToken() {
	c.capturePeerSecrets()
	c.opts.TrustedDeviceToken = nil
	c.trustedDevice.token = nil
	c.trustedDevice.responseToken = nil
}

func (c *Conn) trustedDeviceEligible() bool {
	if c.sc == nil || !c.sc.IsSecured() || isDirectIP(c.peerID) {
		return false
	}
	return len(c.peerIdentityKey) == trustedDeviceTokenBytes
}

func (c *Conn) beginTrustedDeviceLogin() error {
	c.trustedDevice = trustedDeviceLoginState{initialized: true}
	if !c.trustedDeviceEligible() {
		if c.opts.TrustDevice {
			if isDirectIP(c.peerID) {
				return newTrustedDeviceError(
					"trusted_device_unsupported",
					"hbb: trusted-device enrollment is not supported on unsecured direct-IP connections",
				)
			}
			return errTrustedDeviceRequiresSecure
		}
		return nil
	}
	c.trustedDevice.eligible = true
	c.trustedDevice.scope = TrustedDeviceScope(c.opts.Server, c.peerIdentityKey)
	if c.opts.Password != "" && len(c.opts.TrustedDeviceToken) == trustedDeviceTokenBytes &&
		c.opts.TrustedDeviceScope != "" && c.opts.TrustedDeviceScope == c.trustedDevice.scope {
		c.trustedDevice.token = append([]byte(nil), c.opts.TrustedDeviceToken...)
	}
	return nil
}

func (c *Conn) applyTrustedDeviceLoginRequest(lr *pb.LoginRequest) {
	// hwid stays empty: rdcli does not use legacy trusted-device enrollment.
	lr.Hwid = nil
	lr.TrustedDeviceV2Token = nil
	if !c.trustedDevice.eligible {
		return
	}
	lr.TrustedDeviceV2Supported = true
	if c.trustedDevice.token != nil {
		lr.TrustedDeviceV2Token = append([]byte(nil), c.trustedDevice.token...)
		c.trustedDevice.tokenSent = true
	}
}

func (c *Conn) noteTrustedDeviceResponse(lr *pb.LoginResponse) {
	if !c.trustedDevice.initialized {
		c.trustedDevice.initialized = true
	}
	c.trustedDevice.responseSupported = lr.GetTrustedDeviceV2Supported()
	if token := lr.GetTrustedDeviceV2Token(); len(token) > 0 {
		c.trustedDevice.responseToken = append([]byte(nil), token...)
	} else {
		c.trustedDevice.responseToken = nil
	}
}

func (c *Conn) notifyTrustedDeviceRejected() error {
	if !c.trustedDevice.tokenSent || c.trustedDevice.rejectedNotified {
		return nil
	}
	c.trustedDevice.rejectedNotified = true
	if c.opts.OnTrustedDeviceRejected == nil {
		return nil
	}
	if err := c.opts.OnTrustedDeviceRejected(c.trustedDevice.scope); err != nil {
		return errTrustedDeviceClearFailed
	}
	return nil
}

func (c *Conn) finishTrustedDeviceLogin() error {
	token := c.trustedDevice.responseToken
	c.trustedDevice.responseToken = nil
	enrollmentRequested := c.opts.TrustDevice && c.trustedDevice.trustThisDeviceSent && c.trustedDevice.eligible
	if len(token) > 0 {
		if len(token) != trustedDeviceTokenBytes {
			return errTrustedDeviceInvalidToken
		}
		c.addPeerSecretToken(token)
		if !enrollmentRequested {
			return errTrustedDeviceUnsolicited
		}
		if c.opts.OnTrustedDeviceToken == nil {
			return errTrustedDeviceSaveFailed
		}
		if err := c.opts.OnTrustedDeviceToken(append([]byte(nil), token...), c.trustedDevice.scope); err != nil {
			return errTrustedDeviceSaveFailed
		}
		return nil
	}
	if enrollmentRequested {
		return errTrustedDeviceNotRemembered
	}
	if c.opts.TrustDevice && c.trustedDevice.eligible && !c.trustedDevice.tokenSent &&
		!c.trustedDevice.trustThisDeviceSent && !c.otpSent && c.opts.OnTrustedDeviceSkipped != nil {
		c.opts.OnTrustedDeviceSkipped()
	}
	return nil
}

var trustedDeviceServerErrors = map[string]string{
	"Trusted-device credential expired or was revoked; reconnect and authenticate again":         "hbb: trusted-device credential expired or was revoked; reconnect and authenticate again",
	"Trusted-device authorization was revoked; reconnect and authenticate again":                 "hbb: trusted-device authorization was revoked; reconnect and authenticate again",
	"Trusted-device authentication settings changed; reconnect and authenticate again":           "hbb: trusted-device authentication settings changed; reconnect and authenticate again",
	"Trusted-device authentication settings are out of sync; reconnect after configuration sync": "hbb: trusted-device authentication settings are out of sync; reconnect after configuration sync",
	"Trusted-device grants are out of sync; restart the host to synchronize":                     "hbb: trusted-device grants are out of sync; restart the host to synchronize",
	"Trusted-device password configuration changed; reconnect and authenticate again":            "hbb: trusted-device password configuration changed; reconnect and authenticate again",
	"Permanent password is unavailable for trusted devices":                                      "hbb: permanent password is unavailable for trusted devices",
	"Trusted devices require two-factor authentication to be enabled":                            "hbb: trusted devices require two-factor authentication to be enabled",
	"Legacy trusted device expired or was revoked":                                               "hbb: legacy trusted device expired or was revoked",
}

func trustedDeviceServerError(message string) error {
	if fixed, ok := trustedDeviceServerErrors[message]; ok {
		return newTrustedDeviceError("trusted_device_rejected", fixed)
	}
	return nil
}

func (c *Conn) trustedDeviceHandle2FARequired(otp string) error {
	if c.otpSent {
		return errors.New("hbb: repeated peer 2FA challenge; code will not be resent")
	}
	responseSupported := c.trustedDevice.responseSupported
	requested := c.opts.TrustDevice
	if requested && !responseSupported {
		return errTrustedDeviceUnsupported
	}
	if c.trustedDevice.tokenSent && responseSupported {
		if err := c.notifyTrustedDeviceRejected(); err != nil {
			return err
		}
		if otp == "" {
			return errTrustedDeviceRejected
		}
	}
	if otp == "" {
		return errors.New("hbb: peer 2FA required; supply --otp or RDC_OTP")
	}
	if !c.sc.IsSecured() {
		return errors.New("hbb: peer 2FA requires an authenticated encrypted connection; --yes cannot allow sending a code")
	}
	if len(otp) < 6 || len(otp) > 8 || strings.IndexFunc(otp, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return errors.New("hbb: peer 2FA code must contain 6 to 8 ASCII digits")
	}
	trustThisDevice := requested && responseSupported
	c.otpSent = true
	err := contextError(c.context(), c.sendMessage(&pb.Message{
		Union: &pb.Message_Auth_2Fa{Auth_2Fa: &pb.Auth2FA{Code: otp, TrustThisDevice: trustThisDevice}},
	}))
	if err == nil && trustThisDevice {
		c.trustedDevice.trustThisDeviceSent = true
	}
	return err
}

func (c *Conn) trustedDeviceHandleLoginError(message, otp string) (handled bool, err error) {
	switch message {
	case "2FA Required":
		return true, c.trustedDeviceHandle2FARequired(otp)
	case "Wrong 2FA Code":
		return true, errors.New("hbb: peer rejected 2FA code; reconnect with a fresh --otp or RDC_OTP, and add --trust-device to retry trusted-device enrollment")
	case "Online":
		return true, errors.New("hbb: peer is online")
	case "Too many wrong attempts":
		return true, errPeerRateLimited
	case "Please try 1 minute later":
		return true, errPeerRateLimitedMinute
	}
	if serverErr := trustedDeviceServerError(message); serverErr != nil {
		if c.trustedDevice.tokenSent {
			if clearErr := c.notifyTrustedDeviceRejected(); clearErr != nil {
				return true, clearErr
			}
		}
		return true, serverErr
	}
	return false, nil
}
