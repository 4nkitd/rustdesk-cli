package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/4nkitd/rustdesk-cli/internal/config"
	"github.com/4nkitd/rustdesk-cli/internal/hbb"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func runExecCLI(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	root := NewRootCmd()
	root.SilenceErrors = true
	root.SilenceUsage = true
	var out, errOut bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), errOut.String(), err
}

func execTrustedPeerSuccess(token []byte, supported bool) *pb.Message {
	return &pb.Message{Union: &pb.Message_LoginResponse{LoginResponse: &pb.LoginResponse{
		Union: &pb.LoginResponse_PeerInfo{PeerInfo: &pb.PeerInfo{
			Version: "1.5.1", Platform: "Linux", Hostname: "trusted-host",
			Features: &pb.Features{Terminal: true},
		}},
		TrustedDeviceV2Supported: supported,
		TrustedDeviceV2Token:     token,
	}}}
}

func execTrustedTerminalExchange(sc *hbb.SecureConn, output string) error {
	msg := &pb.Message{}
	if err := statusReadPeerMsg(sc, msg); err != nil {
		return err
	}
	open := msg.GetTerminalAction().GetOpen()
	if open == nil {
		return errors.New("expected terminal open")
	}
	id := open.GetTerminalId()
	if err := statusWritePeerMsg(sc, &pb.Message{Union: &pb.Message_TerminalResponse{TerminalResponse: &pb.TerminalResponse{
		Union: &pb.TerminalResponse_Opened{Opened: &pb.TerminalOpened{TerminalId: id, Success: true}},
	}}}); err != nil {
		return err
	}
	if err := statusReadPeerMsg(sc, msg); err != nil {
		return err
	}
	input := msg.GetTerminalAction().GetData()
	if input == nil || input.GetTerminalId() != id {
		return errors.New("expected terminal command data")
	}
	token := regexp.MustCompile(`rdcli-[0-9a-f]{48}`).Find(input.GetData())
	if token == nil {
		return errors.New("missing one-shot completion token")
	}
	payload := fmt.Sprintf("\x1e%s:start\x1f%s\x1e%s:exit:0\x1f", token, output, token)
	if err := statusWritePeerMsg(sc, &pb.Message{Union: &pb.Message_TerminalResponse{TerminalResponse: &pb.TerminalResponse{
		Union: &pb.TerminalResponse_Data{Data: &pb.TerminalData{TerminalId: id, Data: []byte(payload)}},
	}}}); err != nil {
		return err
	}
	if err := statusReadPeerMsg(sc, msg); err != nil {
		return nil
	}
	if msg.GetTerminalAction().GetClose() == nil {
		return errors.New("missing terminal close")
	}
	return nil
}

func execTrustedReuseHandler(token []byte, output string) trustedPeerHandler {
	return func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
		if !login.GetTrustedDeviceV2Supported() || !bytes.Equal(login.GetTrustedDeviceV2Token(), token) || len(login.GetHwid()) != 0 {
			return errors.New("exec login did not reuse stored trusted-device token")
		}
		if login.GetTerminal() == nil {
			return errors.New("exec did not request a terminal login")
		}
		if err := statusWritePeerMsg(sc, execTrustedPeerSuccess(nil, true)); err != nil {
			return err
		}
		return execTrustedTerminalExchange(sc, output)
	}
}

func execTrustedEnrollHandler(token []byte, output string) trustedPeerHandler {
	return func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
		if !login.GetTrustedDeviceV2Supported() || len(login.GetTrustedDeviceV2Token()) != 0 || len(login.GetHwid()) != 0 {
			return errors.New("exec enrollment login request did not advertise v2 without token")
		}
		if err := statusWritePeerMsg(sc, trustedPeerError("2FA Required", true)); err != nil {
			return err
		}
		msg := &pb.Message{}
		if err := statusReadPeerMsg(sc, msg); err != nil {
			return err
		}
		auth := msg.GetAuth_2Fa()
		if auth == nil || auth.GetCode() != "012345" || !auth.GetTrustThisDevice() || len(auth.GetHwid()) != 0 {
			return errors.New("exec enrollment Auth2FA did not request trusted device")
		}
		m.recordAuth(auth)
		if err := statusWritePeerMsg(sc, execTrustedPeerSuccess(token, true)); err != nil {
			return err
		}
		return execTrustedTerminalExchange(sc, output)
	}
}

func TestExecTrustedDeviceReusesStoredTokenWithoutOTP(t *testing.T) {
	setupExecTestEnv(t)
	token := trustedToken(0x81)
	mock := newTrustedCLIMock(t, "123456789", execTrustedReuseHandler(token, "ok\n"))
	encrypted, err := hbb.EncryptTrustedDeviceToken(token)
	if err != nil {
		t.Fatal(err)
	}
	cfg := mock.config("pw")
	cfg.SetTrustedDevice("123456789", encrypted, mock.scope())
	configPath := setupExecTestEnv(t)
	saveExecTestConfig(t, cfg)
	before := readFileString(t, configPath)

	stdout, stderr, err := runExecCLI(t, "exec", "--target", "123456789", "--json", "--relay", "--timeout", "2s", "--", "echo", "hi")
	if err != nil {
		t.Fatalf("exec with stored token failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	var summary execSummaryJSON
	if err := json.Unmarshal([]byte(stdout), &summary); err != nil || !summary.Success || len(summary.Results) != 1 || summary.Results[0].Output != "ok\n" {
		t.Fatalf("exec JSON = %q err=%v", stdout, err)
	}
	if len(mock.authRequests()) != 0 {
		t.Fatal("stored token reuse requested an OTP")
	}
	if got := readFileString(t, configPath); got != before {
		t.Fatal("stored token reuse changed config")
	}
	for _, secret := range []string{hexOf(token), encrypted} {
		if strings.Contains(stdout+stderr, secret) {
			t.Fatalf("exec output leaked trusted-device secret %q", secret)
		}
	}
}

func TestExecTrustedDeviceExplicitEnrollmentSavesToken(t *testing.T) {
	setupExecTestEnv(t)
	token := trustedToken(0x82)
	mock := newTrustedCLIMock(t, "123456789", execTrustedEnrollHandler(token, "enrolled\n"))
	saveExecTestConfig(t, mock.config("pw"))
	auditPath := filepath.Join(t.TempDir(), "exec-trust-audit.jsonl")
	stdout, stderr, err := runExecCLI(t, "exec", "--trust-device", "--otp", "012345", "--target", "123456789",
		"--json", "--relay", "--timeout", "2s", "--audit-log", auditPath, "--", "echo", "hi")
	if err != nil {
		t.Fatalf("exec enrollment failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	var summary execSummaryJSON
	if err := json.Unmarshal([]byte(stdout), &summary); err != nil || !summary.Success || len(summary.Results) != 1 || summary.Results[0].Output != "enrolled\n" {
		t.Fatalf("exec JSON = %q err=%v", stdout, err)
	}
	loaded, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	stored, scope, ok := loaded.TrustedDevice("123456789")
	if !ok || scope != mock.scope() {
		t.Fatalf("stored trusted device = %q scope=%q ok=%v", stored, scope, ok)
	}
	decrypted, err := hbb.DecryptTrustedDeviceToken(stored)
	if err != nil || !bytes.Equal(decrypted, token) {
		t.Fatalf("stored token decrypt = %x, %v", decrypted, err)
	}
	audit := readFileString(t, auditPath)
	for _, secret := range append(hbb.TrustedDeviceTokenSecretForms(token), stored, mock.scope(), "012345", "pw") {
		if secret != "" && (strings.Contains(stdout+stderr, secret) || strings.Contains(audit, secret)) {
			t.Fatalf("exec enrollment leaked secret %q", secret)
		}
	}
	events := readAuditEvents(t, auditPath)
	started, finished := 0, 0
	for _, event := range events {
		if event["action"] != "exec" {
			t.Fatalf("unexpected audit action: %v", event)
		}
		switch event["outcome"] {
		case "started":
			started++
		case "success":
			finished++
		}
	}
	if started < 2 || finished != 1 {
		t.Fatalf("exec enrollment audit events = %v", events)
	}
}

func TestExecTrustedDeviceConfigWritePolicyDeniedBeforeDial(t *testing.T) {
	setupExecTestEnv(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	saveExecTestConfig(t, &config.Config{
		Server: listener.Addr().String(),
		Peers:  map[string]config.Peer{"123456789": {Name: "home", Password: "pw"}},
	})
	policy := writePolicyFile(t, `{"version":1,"allow_config_write":false}`)
	auditPath := filepath.Join(t.TempDir(), "deny.jsonl")
	stdout, stderr, err := runExecCLI(t, "exec", "--trust-device", "--otp", "012345", "--target", "123456789",
		"--policy", policy, "--audit-log", auditPath, "--timeout", "1s", "--json", "--", "true")
	var de *execPolicyTargetError
	if err == nil || isPolicyError(err) == false || errors.As(err, &de) || !strings.Contains(err.Error(), "config_write") {
		t.Fatalf("expected config_write policy denial, err=%v stdout=%q stderr=%q", err, stdout, stderr)
	}
	if !strings.Contains(stdout, "config_write") && !strings.Contains(stderr, "config_write") {
		t.Fatalf("denial output missing config_write: stdout=%q stderr=%q", stdout, stderr)
	}
	assertNoTCPConnection(t, listener, 80*time.Millisecond)
	events := readAuditEvents(t, auditPath)
	if len(events) != 1 || events[0]["action"] != "exec" || events[0]["outcome"] != "denied" {
		t.Fatalf("policy denial audit = %v", events)
	}
}

func TestExecTrustedDeviceDirectIPRejectedBeforeDial(t *testing.T) {
	setupExecTestEnv(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	direct := listener.Addr().String()
	saveExecTestConfig(t, &config.Config{
		Peers: map[string]config.Peer{direct: {Name: "direct", Password: "pw"}},
	})
	auditPath := filepath.Join(t.TempDir(), "direct-reject.jsonl")
	stdout, stderr, err := runExecCLI(t, "exec", "--trust-device", "--target", direct, "--json",
		"--server", "srv.example", "--audit-log", auditPath, "--timeout", "1s", "--", "true")
	if err == nil || !strings.Contains(err.Error(), "direct-IP") || !strings.Contains(err.Error(), "trusted-device") {
		t.Fatalf("direct-IP trust rejection = %v stdout=%q stderr=%q", err, stdout, stderr)
	}
	assertNoTCPConnection(t, listener, 80*time.Millisecond)
	events := readAuditEvents(t, auditPath)
	var failure map[string]any
	for _, event := range events {
		if event["action"] == "exec" && event["outcome"] == "failure" {
			failure = event
		}
	}
	if failure == nil {
		t.Fatalf("missing exec failure audit event: %v", events)
	}
	if failure["peer_id"] != direct {
		t.Fatalf("failure audit peer_id = %v, want %q; events=%v", failure["peer_id"], direct, events)
	}
	if failure["server"] != "srv.example" {
		t.Fatalf("failure audit server = %v, want srv.example; events=%v", failure["server"], events)
	}
	if msg, _ := failure["error"].(string); !strings.Contains(msg, "direct-IP") {
		t.Fatalf("failure audit error = %q, want direct-IP rejection", msg)
	}
}

func TestExecTrustedDeviceRejectedTokenHintsReadOnlyAndOTPFallback(t *testing.T) {
	oldToken := trustedToken(0x83)
	encrypted, err := hbb.EncryptTrustedDeviceToken(oldToken)
	if err != nil {
		t.Fatal(err)
	}
	for _, withOTP := range []bool{false, true} {
		mode := "no OTP"
		if withOTP {
			mode = "OTP fallback"
		}
		t.Run(mode, func(t *testing.T) {
			mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
				if !bytes.Equal(login.GetTrustedDeviceV2Token(), oldToken) {
					return errors.New("exec did not send stored token")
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
					return errors.New("exec OTP fallback sent unexpected Auth2FA")
				}
				if err := statusWritePeerMsg(sc, execTrustedPeerSuccess(nil, true)); err != nil {
					return err
				}
				return execTrustedTerminalExchange(sc, "fallback\n")
			})
			cfg := mock.config("pw")
			cfg.SetTrustedDevice("123456789", encrypted, mock.scope())
			configPath := setupExecTestEnv(t)
			saveExecTestConfig(t, cfg)
			before := readFileString(t, configPath)
			args := []string{"exec", "--target", "123456789", "--json", "--relay", "--timeout", "2s"}
			if withOTP {
				args = append(args, "--otp", "012345")
			}
			args = append(args, "--", "echo", "hi")
			stdout, stderr, err := runExecCLI(t, args...)
			if withOTP {
				if err != nil {
					t.Fatalf("exec OTP fallback failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
				}
				var summary execSummaryJSON
				if err := json.Unmarshal([]byte(stdout), &summary); err != nil || !summary.Success || len(summary.Results) != 1 || summary.Results[0].Output != "fallback\n" {
					t.Fatalf("exec OTP fallback JSON = %q err=%v", stdout, err)
				}
			} else {
				var silent *SilentExitError
				if !errors.As(err, &silent) || silent.Code != 1 {
					t.Fatalf("exec rejection error = %T %v stdout=%q stderr=%q", err, err, stdout, stderr)
				}
				var summary execSummaryJSON
				if err := json.Unmarshal([]byte(stdout), &summary); err != nil || summary.Success || len(summary.Results) != 1 {
					t.Fatalf("exec rejection JSON = %q err=%v", stdout, err)
				}
				for _, want := range []string{"--otp", "RDC_OTP", "auth trust", "auth forget"} {
					if !strings.Contains(summary.Results[0].Error, want) {
						t.Fatalf("exec rejection error missing %q: %q", want, summary.Results[0].Error)
					}
				}
			}
			if !strings.Contains(stderr, "re-enroll") || !strings.Contains(stderr, "auth forget") {
				t.Fatalf("exec rejection stderr missing hint: %q", stderr)
			}
			if readFileString(t, configPath) != before {
				t.Fatal("exec without --trust-device modified config")
			}
		})
	}
}

func TestExecPerHostTrustedDeviceIsolation(t *testing.T) {
	setupExecTestEnv(t)
	token := trustedToken(0x84)
	mock := newTrustedCLIMock(t, "111111111", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
		switch login.GetUsername() {
		case "111111111":
			if !bytes.Equal(login.GetTrustedDeviceV2Token(), token) {
				return errors.New("trusted peer did not receive its stored token")
			}
			if login.GetTerminal() == nil {
				return errors.New("trusted peer did not request terminal login")
			}
			if err := statusWritePeerMsg(sc, execTrustedPeerSuccess(nil, true)); err != nil {
				return err
			}
			return execTrustedTerminalExchange(sc, "trusted-out\n")
		case "222222222":
			if len(login.GetTrustedDeviceV2Token()) != 0 {
				return errors.New("password peer received another host's trusted-device token")
			}
			if login.GetTerminal() == nil {
				return errors.New("password peer did not request terminal login")
			}
			if err := statusWritePeerMsg(sc, execTrustedPeerSuccess(nil, true)); err != nil {
				return err
			}
			return execTrustedTerminalExchange(sc, "password-out\n")
		default:
			return fmt.Errorf("unexpected login user %q", login.GetUsername())
		}
	})
	mock.addPeerID("222222222")
	encrypted, err := hbb.EncryptTrustedDeviceToken(token)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Server: mock.rvAddr,
		Key:    mock.key,
		Peers: map[string]config.Peer{
			"111111111": {Name: "trusted", Password: "pw1"},
			"222222222": {Name: "password", Password: "pw2"},
		},
	}
	cfg.SetTrustedDevice("111111111", encrypted, mock.scope())
	configPath := setupExecTestEnv(t)
	saveExecTestConfig(t, cfg)
	stdout, stderr, err := runExecCLI(t, "exec", "--target", "111111111", "--target", "222222222",
		"--json", "--parallel", "2", "--relay", "--timeout", "2s", "--", "echo", "hi")
	if err != nil {
		t.Fatalf("per-host exec failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	var summary execSummaryJSON
	if err := json.Unmarshal([]byte(stdout), &summary); err != nil || !summary.Success || len(summary.Results) != 2 {
		t.Fatalf("per-host JSON = %q err=%v", stdout, err)
	}
	if summary.Results[0].ID != "111111111" || summary.Results[0].Output != "trusted-out\n" ||
		summary.Results[1].ID != "222222222" || summary.Results[1].Output != "password-out\n" {
		t.Fatalf("per-host results = %+v", summary.Results)
	}
	if strings.Contains(stderr, "note:") {
		t.Fatalf("unexpected exec stderr notes: %q", stderr)
	}
	loaded, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got, scope, ok := loaded.TrustedDevice("111111111"); !ok || got != encrypted || scope != mock.scope() {
		t.Fatal("trusted peer credential changed")
	}
	other := loaded.Peers["222222222"]
	if other.TrustedDeviceToken != "" || other.TrustedDeviceScope != "" {
		t.Fatalf("password peer gained trusted-device fields: %+v", other)
	}
	_ = configPath
}

func hexOf(token []byte) string {
	return fmt.Sprintf("%x", token)
}

func TestExecTrustedDeviceParallelEnrollmentSavesBothTokens(t *testing.T) {
	setupExecTestEnv(t)
	tokens := map[string][]byte{
		"111111111": trustedToken(0x91),
		"222222222": trustedToken(0x92),
	}
	mock := newTrustedCLIMock(t, "111111111", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
		id := login.GetUsername()
		token, ok := tokens[id]
		if !ok {
			return fmt.Errorf("unexpected login user %q", id)
		}
		if !login.GetTrustedDeviceV2Supported() || len(login.GetTrustedDeviceV2Token()) != 0 {
			return errors.New("parallel enrollment login did not advertise v2 cleanly")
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
			return errors.New("parallel enrollment Auth2FA did not request trusted device")
		}
		m.recordAuth(auth)
		if err := statusWritePeerMsg(sc, execTrustedPeerSuccess(token, true)); err != nil {
			return err
		}
		return execTrustedTerminalExchange(sc, "enrolled-"+id+"\n")
	})
	mock.addPeerID("222222222")
	saveExecTestConfig(t, &config.Config{
		Server: mock.rvAddr,
		Key:    mock.key,
		Peers: map[string]config.Peer{
			"111111111": {Name: "peer-a", Password: "pw"},
			"222222222": {Name: "peer-b", Password: "pw"},
		},
		Tags: map[string][]string{},
	})
	stdout, stderr, err := runExecCLI(t, "exec", "--trust-device", "--otp", "012345",
		"--target", "111111111", "--target", "222222222", "--parallel", "2",
		"--json", "--relay", "--timeout", "3s", "--", "echo", "hi")
	if err != nil {
		t.Fatalf("parallel enrollment failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	var summary execSummaryJSON
	if err := json.Unmarshal([]byte(stdout), &summary); err != nil || !summary.Success || len(summary.Results) != 2 {
		t.Fatalf("parallel enrollment JSON = %q err=%v", stdout, err)
	}
	if len(mock.authRequests()) != 2 {
		t.Fatalf("enrollment Auth2FA count = %d, want 2", len(mock.authRequests()))
	}
	loaded, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range tokens {
		stored, scope, ok := loaded.TrustedDevice(id)
		if !ok || scope != mock.scope() {
			t.Fatalf("%s stored trusted device = %q scope=%q ok=%v", id, stored, scope, ok)
		}
		decrypted, err := hbb.DecryptTrustedDeviceToken(stored)
		if err != nil || !bytes.Equal(decrypted, want) {
			t.Fatalf("%s decrypted token = %x, %v; want %x", id, decrypted, err, want)
		}
	}
}
