package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/protobuf/proto"

	"github.com/4nkitd/rustdesk-cli/internal/config"
	"github.com/4nkitd/rustdesk-cli/internal/hbb"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

type trustedPeerHandler func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error

type trustedCLIMock struct {
	t          *testing.T
	peerID     string
	peerIDs    map[string]bool
	rvAddr     string
	key        string
	peerPub    ed25519.PublicKey
	peerPriv   ed25519.PrivateKey
	rendezvous net.Listener
	peer       net.Listener
	stopOnce   sync.Once
	wg         sync.WaitGroup
	mu         sync.Mutex
	err        error
	handler    trustedPeerHandler
	logins     []*pb.LoginRequest
	auths      []*pb.Auth2FA
	conns      atomic.Int32
	unsigned   bool
}

func newTrustedCLIMock(t *testing.T, peerID string, handler trustedPeerHandler) *trustedCLIMock {
	t.Helper()
	rv, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	peer, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		rv.Close()
		t.Fatal(err)
	}
	serverPub, serverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerPub, peerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := &trustedCLIMock{
		t: t, peerID: peerID, peerIDs: map[string]bool{peerID: true}, rvAddr: rv.Addr().String(),
		key: base64.StdEncoding.EncodeToString(serverPub), peerPub: peerPub, peerPriv: peerPriv,
		rendezvous: rv, peer: peer, handler: handler,
	}
	m.wg.Add(2)
	go func() { defer m.wg.Done(); m.serveRendezvous(serverPriv, peerPriv) }()
	go func() { defer m.wg.Done(); m.servePeer() }()
	t.Cleanup(m.stop)
	return m
}

func (m *trustedCLIMock) acceptsPeer(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.peerIDs[id]
}

func (m *trustedCLIMock) addPeerID(id string) {
	m.mu.Lock()
	m.peerIDs[id] = true
	m.mu.Unlock()
}

func (m *trustedCLIMock) serveRendezvous(serverPriv, _ ed25519.PrivateKey) {
	for {
		conn, err := m.rendezvous.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				m.fail(fmt.Errorf("trusted mock rendezvous accept: %w", err))
			}
			return
		}
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			msg, err := statusReadRendezvous(conn)
			if err != nil {
				m.fail(fmt.Errorf("trusted mock rendezvous read: %w", err))
				return
			}
			switch {
			case msg.GetOnlineRequest() != nil:
				peers := msg.GetOnlineRequest().GetPeers()
				states := make([]byte, (len(peers)+7)/8)
				for i, peer := range peers {
					if m.acceptsPeer(peer) {
						states[i/8] |= 0x01 << (7 - i%8)
					}
				}
				if err := statusWriteRendezvous(conn, &pb.RendezvousMessage{Union: &pb.RendezvousMessage_OnlineResponse{OnlineResponse: &pb.OnlineResponse{States: states}}}); err != nil {
					m.fail(fmt.Errorf("trusted mock online response: %w", err))
				}
			case msg.GetPunchHoleRequest() != nil:
				punchID := msg.GetPunchHoleRequest().GetId()
				if !m.acceptsPeer(punchID) {
					m.fail(fmt.Errorf("trusted mock unexpected punch peer %q", punchID))
					return
				}
				identity, _ := statusSignedIdentity(serverPriv, punchID, m.peerPub)
				relay := &pb.RelayResponse{RelayServer: m.peer.Addr().String(), Uuid: "trusted-relay"}
				if !m.isUnsigned() {
					relay.Union = &pb.RelayResponse_Pk{Pk: identity}
				}
				if err := statusWriteRendezvous(conn, &pb.RendezvousMessage{Union: &pb.RendezvousMessage_RelayResponse{RelayResponse: relay}}); err != nil {
					m.fail(fmt.Errorf("trusted mock relay response: %w", err))
				}
			default:
				m.fail(fmt.Errorf("trusted mock unexpected rendezvous request %T", msg.GetUnion()))
			}
		}()
	}
}

func (m *trustedCLIMock) servePeer() {
	for {
		conn, err := m.peer.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				m.fail(fmt.Errorf("trusted mock peer accept: %w", err))
			}
			return
		}
		m.conns.Add(1)
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			if m.isUnsigned() {
				frame, err := trustedReadOneFrame(conn)
				if err != nil {
					m.fail(fmt.Errorf("trusted mock unsigned relay read: %w", err))
					return
				}
				relay := &pb.RendezvousMessage{}
				if err := proto.Unmarshal(frame, relay); err != nil {
					m.fail(fmt.Errorf("trusted mock unsigned relay decode: %w", err))
					return
				}
				relayID := relay.GetRequestRelay().GetId()
				if !m.acceptsPeer(relayID) {
					m.fail(fmt.Errorf("trusted mock unexpected relay peer %q", relayID))
					return
				}
				frame, err = trustedReadOneFrame(conn)
				if err != nil {
					m.fail(fmt.Errorf("trusted mock unsigned read: %w", err))
					return
				}
				var msg pb.Message
				if err := proto.Unmarshal(frame, &msg); err != nil {
					m.fail(fmt.Errorf("trusted mock unsigned decode: %w", err))
					return
				}
				if msg.GetLoginRequest() != nil {
					m.fail(errors.New("trusted mock unsigned connection received a login request"))
				}
				return
			}
			relay, err := statusReadRendezvous(conn)
			if err != nil {
				m.fail(fmt.Errorf("trusted mock relay read: %w", err))
				return
			}
			relayID := relay.GetRequestRelay().GetId()
			if !m.acceptsPeer(relayID) {
				m.fail(fmt.Errorf("trusted mock unexpected relay peer %q", relayID))
				return
			}
			keyPair, err := hbb.GenerateKeyPair()
			if err != nil {
				m.fail(err)
				return
			}
			identity, err := statusSignedIdentity(m.peerPriv, relayID, keyPair.Pub)
			if err != nil {
				m.fail(err)
				return
			}
			sc := hbb.NewSecureConn(conn)
			if err := statusWritePeerMsg(sc, &pb.Message{Union: &pb.Message_SignedId{SignedId: &pb.SignedId{Id: identity}}}); err != nil {
				m.fail(fmt.Errorf("trusted mock signed id: %w", err))
				return
			}
			var message pb.Message
			if err := statusReadPeerMsg(sc, &message); err != nil {
				m.fail(fmt.Errorf("trusted mock public key: %w", err))
				return
			}
			publicKey := message.GetPublicKey()
			if publicKey == nil {
				m.fail(errors.New("trusted mock expected public key exchange"))
				return
			}
			key, err := hbb.DecryptSymmetricKey(publicKey.GetSymmetricValue(), publicKey.GetAsymmetricValue(), keyPair.Priv)
			if err != nil {
				m.fail(fmt.Errorf("trusted mock key exchange: %w", err))
				return
			}
			sc.SetKey(key)
			if err := statusWritePeerMsg(sc, &pb.Message{Union: &pb.Message_Hash{Hash: &pb.Hash{Salt: "salt", Challenge: "challenge"}}}); err != nil {
				m.fail(fmt.Errorf("trusted mock hash: %w", err))
				return
			}
			message.Reset()
			if err := statusReadPeerMsg(sc, &message); err != nil {
				m.fail(fmt.Errorf("trusted mock login: %w", err))
				return
			}
			login := message.GetLoginRequest()
			if login == nil {
				m.fail(errors.New("trusted mock expected login request"))
				return
			}
			m.mu.Lock()
			m.logins = append(m.logins, proto.Clone(login).(*pb.LoginRequest))
			handler := m.handler
			m.mu.Unlock()
			if err := handler(m, sc, login); err != nil {
				m.fail(err)
			}
		}()
	}
}

func (m *trustedCLIMock) setHandler(handler trustedPeerHandler) {
	m.mu.Lock()
	m.handler = handler
	m.mu.Unlock()
}

func (m *trustedCLIMock) setUnsigned() {
	m.mu.Lock()
	m.unsigned = true
	m.mu.Unlock()
}

func (m *trustedCLIMock) isUnsigned() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.unsigned
}

func (m *trustedCLIMock) recordAuth(auth *pb.Auth2FA) {
	m.mu.Lock()
	m.auths = append(m.auths, proto.Clone(auth).(*pb.Auth2FA))
	m.mu.Unlock()
}

func (m *trustedCLIMock) loginRequests() []*pb.LoginRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*pb.LoginRequest, 0, len(m.logins))
	for _, lr := range m.logins {
		out = append(out, proto.Clone(lr).(*pb.LoginRequest))
	}
	return out
}

func (m *trustedCLIMock) authRequests() []*pb.Auth2FA {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*pb.Auth2FA, 0, len(m.auths))
	for _, auth := range m.auths {
		out = append(out, proto.Clone(auth).(*pb.Auth2FA))
	}
	return out
}

func (m *trustedCLIMock) fail(err error) {
	if err == nil {
		return
	}
	m.mu.Lock()
	if m.err == nil {
		m.err = err
	}
	m.mu.Unlock()
}

func (m *trustedCLIMock) stop() {
	m.stopOnce.Do(func() {
		m.rendezvous.Close()
		m.peer.Close()
		m.wg.Wait()
		m.mu.Lock()
		err := m.err
		m.mu.Unlock()
		if err != nil {
			m.t.Errorf("%v", err)
		}
	})
}

func (m *trustedCLIMock) config(password string) *config.Config {
	return &config.Config{
		Server: m.rvAddr,
		Key:    m.key,
		Peers:  map[string]config.Peer{m.peerID: {Name: "home", Password: password}},
		Tags:   map[string][]string{},
	}
}

func (m *trustedCLIMock) scope() string {
	return hbb.TrustedDeviceScope(m.rvAddr, m.peerPub)
}

func trustedToken(fill byte) []byte {
	token := make([]byte, 32)
	for i := range token {
		token[i] = fill + byte(i)
	}
	return token
}

func trustedPeerSuccess(token []byte, supported bool) *pb.Message {
	return &pb.Message{Union: &pb.Message_LoginResponse{LoginResponse: &pb.LoginResponse{
		Union:                    &pb.LoginResponse_PeerInfo{PeerInfo: &pb.PeerInfo{Version: "1.5.1", Platform: "Linux", Hostname: "trusted-host"}},
		TrustedDeviceV2Supported: supported,
		TrustedDeviceV2Token:     token,
	}}}
}

func trustedPeerError(message string, supported bool) *pb.Message {
	return &pb.Message{Union: &pb.Message_LoginResponse{LoginResponse: &pb.LoginResponse{
		Union: &pb.LoginResponse_Error{Error: message}, TrustedDeviceV2Supported: supported,
	}}}
}

func trustedEnrollHandler(token []byte) trustedPeerHandler {
	return func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
		if !login.GetTrustedDeviceV2Supported() || len(login.GetTrustedDeviceV2Token()) != 0 || len(login.GetHwid()) != 0 {
			return errors.New("enrollment login request did not advertise v2 without token")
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
			return errors.New("enrollment Auth2FA did not request trusted device")
		}
		m.recordAuth(auth)
		return statusWritePeerMsg(sc, trustedPeerSuccess(token, true))
	}
}

func trustedReuseHandler(token []byte) trustedPeerHandler {
	return func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
		if !login.GetTrustedDeviceV2Supported() || !bytes.Equal(login.GetTrustedDeviceV2Token(), token) || len(login.GetHwid()) != 0 {
			return errors.New("reuse login request did not send stored token")
		}
		return statusWritePeerMsg(sc, trustedPeerSuccess(nil, true))
	}
}

func trustedReadOneFrame(conn net.Conn) ([]byte, error) {
	var buf []byte
	one := make([]byte, 1)
	for {
		frame, ok := hbb.DecodeFrame(&buf)
		if ok {
			return frame, nil
		}
		n, err := conn.Read(one)
		if n > 0 {
			buf = append(buf, one[0])
		}
		if err != nil {
			return nil, err
		}
	}
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestTrustedDeviceFlagDefaultsHelpAndDialOpts(t *testing.T) {
	setupExecTestEnv(t)
	root := NewRootCmd()
	flag := root.PersistentFlags().Lookup("trust-device")
	if flag == nil || flag.DefValue != "false" || flag.Value.Type() != "bool" {
		t.Fatalf("--trust-device flag = %v", flag)
	}
	out, err := runCLI(t, "--help")
	if err != nil || !strings.Contains(out, "--trust-device") {
		t.Fatalf("root help missing --trust-device: %v\n%s", err, out)
	}
	for _, path := range [][]string{{"auth", "trust", "--help"}, {"auth", "forget", "--help"}} {
		out, err := runCLI(t, path...)
		if err != nil || !strings.Contains(out, "--otp") || !strings.Contains(out, "--json") || !strings.Contains(out, "--timeout") {
			t.Fatalf("help %v missing inherited flags: %v\n%s", path, err, out)
		}
	}
	trustHelp, err := runCLI(t, "auth", "trust", "--help")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"RustDesk 1.5.1+", "permanent-password", "2FA", "fresh OTP", "trusted devices enabled", "config_write", "replacement", "-c/--connect", "desktop capture", "--trust-device", "--json", "peer_id"} {
		if !strings.Contains(trustHelp, want) {
			t.Fatalf("auth trust help missing %q:\n%s", want, trustHelp)
		}
	}
	forgetHelp, err := runCLI(t, "auth", "forget", "--help")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"locally", "does not", "revoke", "config_write", "-c/--connect", "--json", "peer_id"} {
		if !strings.Contains(forgetHelp, want) {
			t.Fatalf("auth forget help missing %q:\n%s", want, forgetHelp)
		}
	}

	token := trustedToken(5)
	encrypted, err := hbb.EncryptTrustedDeviceToken(token)
	if err != nil {
		t.Fatal(err)
	}
	scope := "v2|srv.example:21116|abc"
	saveExecTestConfig(t, &config.Config{
		Server: "srv.example",
		Peers: map[string]config.Peer{
			"123456789": {Name: "home", Password: "pw", TrustedDeviceToken: encrypted, TrustedDeviceScope: scope},
			"987654321": {Name: "bad", Password: "pw", TrustedDeviceToken: "not-valid", TrustedDeviceScope: scope},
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
	if !opts.TrustDevice || !bytes.Equal(opts.TrustedDeviceToken, token) || opts.TrustedDeviceScope != scope {
		t.Fatalf("trusted dial opts = %+v", opts)
	}
	if opts.OnTrustedDeviceToken == nil || opts.OnTrustedDeviceRejected == nil || opts.OnTrustedDeviceSkipped == nil {
		t.Fatal("trust-device callbacks not installed")
	}
	plain := &cobra.Command{Use: "test"}
	registerCommonFlags(plain)
	var plainErr bytes.Buffer
	plain.SetErr(&plainErr)
	if err := plain.ParseFlags(nil); err != nil {
		t.Fatal(err)
	}
	beforePlain := readFileString(t, config.Path())
	auto, err := dialOptsChecked(plain, "123456789", "pw", pb.ConnType_DEFAULT_CONN)
	if err != nil {
		t.Fatal(err)
	}
	if auto.TrustDevice || !bytes.Equal(auto.TrustedDeviceToken, token) || auto.TrustedDeviceScope != scope {
		t.Fatalf("auto-use opts = %+v", auto)
	}
	if auto.OnTrustedDeviceRejected == nil || auto.OnTrustedDeviceToken != nil {
		t.Fatal("auto-use command callbacks incorrect")
	}
	if err := auto.OnTrustedDeviceRejected(scope); err != nil {
		t.Fatalf("non-mutating rejection note returned error: %v", err)
	}
	if readFileString(t, config.Path()) != beforePlain {
		t.Fatal("non-trust command rejection callback modified config")
	}
	if !strings.Contains(plainErr.String(), "re-enroll") || !strings.Contains(plainErr.String(), "auth forget") {
		t.Fatalf("non-trust rejection note = %q", plainErr.String())
	}
	malformed, err := dialOptsChecked(plain, "987654321", "pw", pb.ConnType_DEFAULT_CONN)
	if err != nil {
		t.Fatal(err)
	}
	if len(malformed.TrustedDeviceToken) != 0 {
		t.Fatal("malformed stored token was attached")
	}
	statusCmd := &cobra.Command{Use: "status"}
	registerCommonFlags(statusCmd)
	var statusErr bytes.Buffer
	statusCmd.SetErr(&statusErr)
	if err := statusCmd.ParseFlags(nil); err != nil {
		t.Fatal(err)
	}
	beforeStatus := readFileString(t, config.Path())
	statusOpts, err := dialOptsChecked(statusCmd, "123456789", "pw", pb.ConnType_DEFAULT_CONN)
	if err != nil {
		t.Fatal(err)
	}
	if statusOpts.OnTrustedDeviceToken != nil || statusOpts.OnTrustedDeviceRejected == nil {
		t.Fatal("read-only status installed mutating or missing rejection callbacks")
	}
	if err := statusOpts.OnTrustedDeviceRejected(scope); err != nil {
		t.Fatalf("read-only rejection callback returned error: %v", err)
	}
	if readFileString(t, config.Path()) != beforeStatus {
		t.Fatal("read-only status rejection callback modified config")
	}
	if !strings.Contains(statusErr.String(), "auth trust") || !strings.Contains(statusErr.String(), "auth forget") {
		t.Fatalf("read-only rejection note = %q", statusErr.String())
	}
}

func TestTrustedDevicePolicyConfigWriteAndDirectRejectionBeforeDial(t *testing.T) {
	setupExecTestEnv(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var dials atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			conn.Close()
		}
	}()
	saveExecTestConfig(t, &config.Config{
		Server: listener.Addr().String(),
		Peers: map[string]config.Peer{
			"123456789":  {Name: "home", Password: "pw"},
			"192.0.2.10": {Name: "direct", Password: "pw", AllowInsecure: true},
		},
	})
	policy := writePolicyFile(t, `{"version":1,"allow_config_write":false}`)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	out, err := runCLI(t, "status", "123456789", "--trust-device", "--policy", policy, "--audit-log", auditPath, "--timeout", "1s")
	if err == nil || !isPolicyError(err) || !strings.Contains(err.Error(), "config_write") {
		t.Fatalf("expected config_write policy denial, got err=%v out=%q", err, out)
	}
	if dials.Load() != 0 {
		t.Fatalf("policy-denied trust command dialed %d times", dials.Load())
	}
	events := readAuditEvents(t, auditPath)
	if len(events) != 1 || events[0]["action"] != "status" || events[0]["outcome"] != "denied" {
		t.Fatalf("policy denial audit = %v", events)
	}
	out, err = runCLI(t, "auth", "trust", "123456789", "--policy", policy, "--otp", "012345", "--timeout", "1s")
	if err == nil || !isPolicyError(err) || !strings.Contains(err.Error(), "config_write") {
		t.Fatalf("auth trust policy denial = %v out=%q", err, out)
	}
	if dials.Load() != 0 {
		t.Fatalf("policy-denied auth trust dialed %d times", dials.Load())
	}
	out, err = runCLI(t, "status", "192.0.2.10", "--trust-device", "--yes", "--timeout", "1s")
	if err == nil || !strings.Contains(err.Error(), "direct-IP") || !strings.Contains(err.Error(), "trusted-device") {
		t.Fatalf("direct trust rejection = %v out=%q", err, out)
	}
	out, err = runCLI(t, "auth", "trust", "192.0.2.10", "--otp", "012345", "--timeout", "1s")
	if err == nil || !strings.Contains(err.Error(), "direct-IP") {
		t.Fatalf("direct auth trust rejection = %v out=%q", err, out)
	}
	if dials.Load() != 0 {
		t.Fatalf("direct-IP trust commands dialed %d times", dials.Load())
	}
}

func TestTrustedDeviceCLIEnrollmentReuseStatusForget(t *testing.T) {
	setupExecTestEnv(t)
	token := trustedToken(0x30)
	mock := newTrustedCLIMock(t, "123456789", trustedEnrollHandler(token))
	saveExecTestConfig(t, mock.config("peer-password"))
	auditPath := filepath.Join(t.TempDir(), "trust-audit.jsonl")
	out, err := runCLI(t, "auth", "trust", "123456789", "--otp", "012345", "--relay", "--timeout", "2s", "--audit-log", auditPath)
	if err != nil {
		t.Fatalf("auth trust failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "trusted device saved for 123456789") {
		t.Fatalf("unexpected auth trust output: %q", out)
	}
	logins := mock.loginRequests()
	if len(logins) != 1 || !logins[0].GetTrustedDeviceV2Supported() || len(logins[0].GetTrustedDeviceV2Token()) != 0 || len(logins[0].GetHwid()) != 0 {
		t.Fatalf("unexpected enrollment login requests: %v", logins)
	}
	auths := mock.authRequests()
	if len(auths) != 1 || auths[0].GetCode() != "012345" || !auths[0].GetTrustThisDevice() || len(auths[0].GetHwid()) != 0 {
		t.Fatalf("unexpected Auth2FA requests: %v", auths)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	stored, scope, ok := cfg.TrustedDevice("123456789")
	if !ok || scope != mock.scope() {
		t.Fatalf("stored trusted device = %q scope=%q ok=%v want scope %q", stored, scope, ok, mock.scope())
	}
	decrypted, err := hbb.DecryptTrustedDeviceToken(stored)
	if err != nil || !bytes.Equal(decrypted, token) {
		t.Fatalf("stored token decrypt = %x, %v", decrypted, err)
	}
	rawHex := hex.EncodeToString(token)
	rawBase64 := base64.StdEncoding.EncodeToString(token)
	for _, secret := range []string{rawHex, rawBase64, stored} {
		if strings.Contains(out, secret) {
			t.Fatal("auth trust output leaked token material")
		}
	}
	auditText := readFileString(t, auditPath)
	for _, secret := range []string{rawHex, rawBase64, stored, "012345", "peer-password"} {
		if strings.Contains(auditText, secret) {
			t.Fatalf("audit log leaked %q: %s", secret, auditText)
		}
	}
	events := readAuditEvents(t, auditPath)
	if len(events) != 2 || events[0]["action"] != "auth_trust" || events[0]["outcome"] != "started" ||
		events[1]["action"] != "auth_trust" || events[1]["outcome"] != "success" {
		t.Fatalf("auth trust audit events = %v", events)
	}

	mock.setHandler(trustedReuseHandler(token))
	doctorOut, err := runCLI(t, "doctor", "123456789", "--relay", "--timeout", "2s", "--json")
	if err != nil {
		t.Fatalf("doctor with stored token failed: %v\n%s", err, doctorOut)
	}
	var diag hbb.Diagnostics
	if err := json.Unmarshal([]byte(doctorOut), &diag); err != nil || !diag.OK {
		t.Fatalf("doctor JSON = %s err=%v", doctorOut, err)
	}
	logins = mock.loginRequests()
	if len(logins) != 2 || !bytes.Equal(logins[1].GetTrustedDeviceV2Token(), token) {
		t.Fatalf("doctor did not reuse stored token: %v", logins)
	}
	if len(mock.authRequests()) != 1 {
		t.Fatal("reuse login sent a second OTP")
	}
	if strings.Contains(doctorOut, rawHex) || strings.Contains(doctorOut, rawBase64) {
		t.Fatal("doctor output leaked token")
	}
	afterDoctor, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got, gotScope, ok := afterDoctor.TrustedDevice("123456789"); !ok || got != stored || gotScope != scope {
		t.Fatal("doctor changed stored trusted device")
	}

	statusOut, err := runCLI(t, "status", "123456789", "--relay", "--timeout", "2s")
	if err != nil {
		t.Fatalf("status with stored token failed: %v\n%s", err, statusOut)
	}
	if !strings.Contains(statusOut, "trusted_device_saved: yes") || !strings.Contains(statusOut, "probe: ok") {
		t.Fatalf("status missing trusted device metadata:\n%s", statusOut)
	}
	if strings.Contains(statusOut, rawHex) || strings.Contains(statusOut, rawBase64) {
		t.Fatal("status output leaked token")
	}
	statusJSON, err := runCLI(t, "status", "123456789", "--relay", "--timeout", "2s", "--json")
	if err != nil {
		t.Fatalf("status --json failed: %v\n%s", err, statusJSON)
	}
	report := decodeStatusJSON(t, statusJSON)
	if report.TrustedDeviceSaved == nil || !*report.TrustedDeviceSaved || report.PasswordSaved == nil || !*report.PasswordSaved {
		t.Fatalf("status JSON trusted metadata = %+v", report)
	}
	if strings.Contains(statusJSON, rawHex) || strings.Contains(statusJSON, stored) {
		t.Fatal("status JSON leaked token")
	}

	authJSON, err := runCLI(t, "auth", "status", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var statusObj map[string]any
	if err := json.Unmarshal([]byte(authJSON), &statusObj); err != nil {
		t.Fatal(err)
	}
	if statusObj["version"] != float64(3) || statusObj["trusted_devices"] != float64(1) || statusObj["password_set"] != true {
		t.Fatalf("auth status JSON = %v", statusObj)
	}
	for _, secret := range []string{rawHex, rawBase64, stored, mock.scope()} {
		if strings.Contains(authJSON, secret) {
			t.Fatal("auth status JSON leaked credential metadata")
		}
	}
	authText, err := runCLI(t, "auth", "status")
	if err != nil || !strings.Contains(authText, "trusted devices: 1 peer(s)") {
		t.Fatalf("auth status text = %q err=%v", authText, err)
	}

	// logout and disconnect must preserve trusted-device credentials.
	cfg, err = config.Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg.SetAccessToken("login-token-canary")
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	if out, err := runCLI(t, "auth", "logout"); err != nil || out != "logged out\n" {
		t.Fatalf("auth logout = %q, %v", out, err)
	}
	if out, err := runCLI(t, "disconnect", "123456789"); err != nil || !strings.Contains(out, "disconnected from 123456789") {
		t.Fatalf("disconnect = %q, %v", out, err)
	}
	cfg, err = config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got, gotScope, ok := cfg.TrustedDevice("123456789"); !ok || got != stored || gotScope != scope {
		t.Fatal("logout or disconnect cleared trusted device")
	}
	if cfg.Peers["123456789"].Password != "" {
		t.Fatal("disconnect did not clear password")
	}

	forgetAudit := filepath.Join(t.TempDir(), "forget-audit.jsonl")
	forgetOut, err := runCLI(t, "auth", "forget", "123456789", "--audit-log", forgetAudit)
	if err != nil {
		t.Fatalf("auth forget failed: %v\n%s", err, forgetOut)
	}
	if !strings.Contains(forgetOut, "forgot trusted device for 123456789") || !strings.Contains(forgetOut, "peer-side grant remains") {
		t.Fatalf("unexpected forget output: %q", forgetOut)
	}
	cfg, err = config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := cfg.TrustedDevice("123456789"); ok {
		t.Fatal("auth forget did not clear trusted device")
	}
	if cfg.Peers["123456789"].TrustedDeviceScope != "" {
		t.Fatal("auth forget left scope")
	}
	forgetEvents := readAuditEvents(t, forgetAudit)
	if len(forgetEvents) != 2 || forgetEvents[0]["action"] != "auth_forget" || forgetEvents[0]["outcome"] != "started" ||
		forgetEvents[1]["action"] != "auth_forget" || forgetEvents[1]["outcome"] != "success" {
		t.Fatalf("auth forget audit = %v", forgetEvents)
	}
	if forgetOut, err := runCLI(t, "auth", "forget", "123456789"); err != nil || !strings.Contains(forgetOut, "no trusted device stored for 123456789") {
		t.Fatalf("second forget = %q, %v", forgetOut, err)
	}
	if mock.conns.Load() != 4 {
		t.Fatalf("mock peer connections = %d, want 4 (trust, doctor, two status probes)", mock.conns.Load())
	}
}

func TestTrustedDeviceAuthTrustFailures(t *testing.T) {
	setupExecTestEnv(t)
	markerToken := trustedToken(0x55)

	t.Run("peer without 2FA issues no token", func(t *testing.T) {
		mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
			return statusWritePeerMsg(sc, trustedPeerSuccess(nil, false))
		})
		saveExecTestConfig(t, mock.config("pw"))
		out, err := runCLI(t, "auth", "trust", "123456789", "--otp", "012345", "--relay", "--timeout", "2s")
		if err == nil || !strings.Contains(err.Error(), "did not issue a trusted-device credential") {
			t.Fatalf("got err=%v out=%q", err, out)
		}
		cfg, _ := config.Load()
		if _, _, ok := cfg.TrustedDevice("123456789"); ok {
			t.Fatal("token saved despite missing issuance")
		}
	})
	t.Run("wrong 2fa code", func(t *testing.T) {
		mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
			if err := statusWritePeerMsg(sc, trustedPeerError("2FA Required", true)); err != nil {
				return err
			}
			msg := &pb.Message{}
			if err := statusReadPeerMsg(sc, msg); err != nil {
				return err
			}
			m.recordAuth(msg.GetAuth_2Fa())
			return statusWritePeerMsg(sc, trustedPeerError("Wrong 2FA Code", true))
		})
		saveExecTestConfig(t, mock.config("pw"))
		out, err := runCLI(t, "auth", "trust", "123456789", "--otp", "012345", "--relay", "--timeout", "2s")
		if err == nil || !strings.Contains(err.Error(), "peer rejected 2FA code") || !strings.Contains(err.Error(), "--trust-device") {
			t.Fatalf("got err=%v out=%q", err, out)
		}
		cfg, _ := config.Load()
		if _, _, ok := cfg.TrustedDevice("123456789"); ok {
			t.Fatal("token saved after wrong code")
		}
	})
	t.Run("unsupported 2fa", func(t *testing.T) {
		mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
			return statusWritePeerMsg(sc, trustedPeerError("2FA Required", false))
		})
		saveExecTestConfig(t, mock.config("pw"))
		out, err := runCLI(t, "auth", "trust", "123456789", "--otp", "012345", "--relay", "--timeout", "2s")
		if err == nil || !strings.Contains(err.Error(), "does not support trusted-device") {
			t.Fatalf("got err=%v out=%q", err, out)
		}
		if len(mock.authRequests()) != 0 {
			t.Fatal("OTP sent to unsupported peer")
		}
	})
	t.Run("missing otp", func(t *testing.T) {
		mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
			return statusWritePeerMsg(sc, trustedPeerError("2FA Required", true))
		})
		saveExecTestConfig(t, mock.config("pw"))
		out, err := runCLI(t, "auth", "trust", "123456789", "--relay", "--timeout", "2s")
		if err == nil || !strings.Contains(err.Error(), "supply --otp or RDC_OTP") {
			t.Fatalf("got err=%v out=%q", err, out)
		}
	})
	t.Run("save failure fixed error", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows does not enforce directory write permissions")
		}
		if os.Geteuid() == 0 {
			t.Skip("root bypasses directory permissions")
		}
		mock := newTrustedCLIMock(t, "123456789", trustedEnrollHandler(markerToken))
		configPath := setupExecTestEnv(t)
		saveExecTestConfig(t, mock.config("pw"))
		dir := filepath.Dir(configPath)
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		out, err := runCLI(t, "doctor", "123456789", "--trust-device", "--otp", "012345", "--relay", "--timeout", "2s", "--json")
		if err == nil || !strings.Contains(err.Error(), "could not store the trusted-device credential") {
			t.Fatalf("got err=%v out=%q", err, out)
		}
		for _, secret := range []string{hex.EncodeToString(markerToken), base64.StdEncoding.EncodeToString(markerToken), "012345"} {
			if strings.Contains(out+err.Error(), secret) {
				t.Fatal("save failure leaked credential")
			}
		}
	})
}

func TestTrustedDeviceStatusHintsReadOnlyAndEnroll(t *testing.T) {
	setupExecTestEnv(t)
	token := trustedToken(0x61)

	t.Run("read-only status reports rejected token without modifying config", func(t *testing.T) {
		mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
			if !bytes.Equal(login.GetTrustedDeviceV2Token(), token) {
				return errors.New("status probe did not send stored token")
			}
			return statusWritePeerMsg(sc, trustedPeerError("Trusted-device credential expired or was revoked; reconnect and authenticate again", true))
		})
		encrypted, err := hbb.EncryptTrustedDeviceToken(token)
		if err != nil {
			t.Fatal(err)
		}
		cfg := mock.config("pw")
		cfg.SetTrustedDevice("123456789", encrypted, mock.scope())
		configPath := setupExecTestEnv(t)
		saveExecTestConfig(t, cfg)
		before := readFileString(t, configPath)
		out, errOut, err := runStatusCommand(t, "status", "123456789", "--relay", "--timeout", "2s", "--json")
		if err == nil || statusExitCode(err) != 1 || strings.Contains(errOut, "Error:") {
			t.Fatalf("status exit = %v err=%v out=%s errOut=%s", statusExitCode(err), err, out, errOut)
		}
		report := decodeStatusJSON(t, out)
		if report.Probe != "failed" || report.ProbeErrorCode != "trusted_device_rejected" {
			t.Fatalf("status probe = %+v", report)
		}
		if report.TrustedDeviceSaved == nil || !*report.TrustedDeviceSaved {
			t.Fatalf("read-only status must still report the saved credential: %+v", report)
		}
		if !strings.Contains(errOut, "re-enroll") || !strings.Contains(errOut, "auth forget") {
			t.Fatalf("read-only rejection note missing hint: %q", errOut)
		}
		joined := strings.Join(report.Hints, "\n")
		for _, want := range []string{"--otp", "auth trust", "auth forget"} {
			if !strings.Contains(joined, want) {
				t.Fatalf("status hints missing %q: %v", want, report.Hints)
			}
		}
		if after := readFileString(t, configPath); after != before {
			t.Fatal("read-only status modified config")
		}
		if strings.Contains(out, hex.EncodeToString(token)) || strings.Contains(out, encrypted) {
			t.Fatal("status leaked token")
		}
	})

	t.Run("trust-device status enrolls and saves", func(t *testing.T) {
		mock := newTrustedCLIMock(t, "123456789", trustedEnrollHandler(token))
		configPath := setupExecTestEnv(t)
		saveExecTestConfig(t, mock.config("pw"))
		out, errOut, err := runStatusCommand(t, "status", "123456789", "--trust-device", "--otp", "012345", "--relay", "--timeout", "2s", "--json")
		if err != nil {
			t.Fatalf("status enrollment failed: %v\n%s%s", err, out, errOut)
		}
		report := decodeStatusJSON(t, out)
		if !report.OK || report.TrustedDeviceSaved == nil || !*report.TrustedDeviceSaved {
			t.Fatalf("status enrollment report = %+v", report)
		}
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		got, scope, ok := cfg.TrustedDevice("123456789")
		if !ok || scope != mock.scope() {
			t.Fatalf("status enrollment did not save token: %q %q %v", got, scope, ok)
		}
		decrypted, err := hbb.DecryptTrustedDeviceToken(got)
		if err != nil || !bytes.Equal(decrypted, token) {
			t.Fatalf("status saved token = %x, %v", decrypted, err)
		}
		if strings.Contains(out, hex.EncodeToString(token)) {
			t.Fatal("status enrollment output leaked token")
		}
		if info, err := os.Stat(configPath); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
			t.Fatalf("config file after enrollment: %v %v", info, err)
		}
	})

	t.Run("unsupported peer hint", func(t *testing.T) {
		mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
			return statusWritePeerMsg(sc, trustedPeerError("2FA Required", false))
		})
		setupExecTestEnv(t)
		saveExecTestConfig(t, mock.config("pw"))
		out, errOut, err := runStatusCommand(t, "status", "123456789", "--trust-device", "--otp", "012345", "--relay", "--timeout", "2s", "--json")
		if err == nil || statusExitCode(err) != 1 || strings.Contains(errOut, "Error:") {
			t.Fatalf("status exit = %d err=%v out=%s errOut=%s", statusExitCode(err), err, out, errOut)
		}
		report := decodeStatusJSON(t, out)
		if report.ProbeErrorCode != "trusted_device_unsupported" {
			t.Fatalf("status error = %+v", report)
		}
		joined := strings.Join(report.Hints, "\n")
		if !strings.Contains(joined, "RustDesk 1.5.1+") || !strings.Contains(joined, "2FA") {
			t.Fatalf("status unsupported hints = %v", report.Hints)
		}
	})
}

func TestTrustedDeviceDoctorErrorsAndAuditRedaction(t *testing.T) {
	setupExecTestEnv(t)
	token := trustedToken(0x21)
	encrypted, err := hbb.EncryptTrustedDeviceToken(token)
	if err != nil {
		t.Fatal(err)
	}
	reflected := "reflected-secret " + hex.EncodeToString(token) + " " + base64.StdEncoding.EncodeToString(token) + " " + encrypted
	mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
		return statusWritePeerMsg(sc, trustedPeerError(reflected, true))
	})
	cfg := mock.config("pw")
	cfg.SetTrustedDevice("123456789", encrypted, mock.scope())
	saveExecTestConfig(t, cfg)
	auditPath := filepath.Join(t.TempDir(), "doctor-audit.jsonl")
	out, err := runCLI(t, "doctor", "123456789", "--relay", "--timeout", "2s", "--json", "--audit-log", auditPath)
	var de *hbb.DiagnosticError
	if !errors.As(err, &de) || de.Code != "login_rejected" {
		t.Fatalf("doctor err=%v out=%s", err, out)
	}
	audit := readFileString(t, auditPath)
	for _, secret := range []string{hex.EncodeToString(token), base64.StdEncoding.EncodeToString(token), encrypted} {
		if strings.Contains(out, secret) || strings.Contains(audit, secret) || strings.Contains(err.Error(), secret) {
			t.Fatalf("doctor leaked %q\nout=%s\naudit=%s", secret, out, audit)
		}
	}
}

func TestTrustedDeviceUsageConfigCheckAndMalformedHint(t *testing.T) {
	setupExecTestEnv(t)
	for _, args := range [][]string{
		{"auth", "trust"},
		{"auth", "forget"},
	} {
		out, err := runCLI(t, args...)
		var usage *UsageError
		if !errors.As(err, &usage) || statusExitCode(err) != 2 {
			t.Fatalf("%v: err=%v out=%q", args, err, out)
		}
	}
	authSafetyHome(t)
	authSafetyGUI(t, filepath.Dir(config.Path()), "gui-canary")
	if err := os.MkdirAll(filepath.Dir(config.Path()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config.Path(), []byte("[tags]\npeer = reflected-canary\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runCLI(t, "auth", "trust", "123456789", "--otp", "012345"); err == nil || err.Error() != "auth: could not load config" || strings.Contains(out, "canary") {
		t.Fatalf("auth trust load error = %v out=%q", err, out)
	}

	token := trustedToken(0x44)
	encrypted, err := hbb.EncryptTrustedDeviceToken(token)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{
		Server: "srv.example",
		Peers: map[string]config.Peer{"123456789": {
			Name: "home", Password: "pw",
			TrustedDeviceToken: encrypted, TrustedDeviceScope: "v2|srv.example:21116|abc",
		}},
	})
	for _, args := range [][]string{{"config", "check"}, {"config", "check", "--json"}, {"auth", "status"}, {"auth", "status", "--json"}} {
		out, err := runCLI(t, args...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		for _, secret := range []string{encrypted, hex.EncodeToString(token), base64.StdEncoding.EncodeToString(token), "pw"} {
			if strings.Contains(out, secret) {
				t.Fatalf("%v leaked %q: %s", args, secret, out)
			}
		}
	}
	malformed := &config.Config{
		Server: "srv.example",
		Peers:  map[string]config.Peer{"123456789": {TrustedDeviceToken: "00malformed-canary", TrustedDeviceScope: "v2|srv.example:21116|abc"}},
	}
	saveExecTestConfig(t, malformed)
	cmd := &cobra.Command{Use: "test"}
	registerCommonFlags(cmd)
	var errOut bytes.Buffer
	cmd.SetErr(&errOut)
	if err := cmd.ParseFlags(nil); err != nil {
		t.Fatal(err)
	}
	opts, err := dialOptsChecked(cmd, "123456789", "pw", pb.ConnType_DEFAULT_CONN)
	if err != nil {
		t.Fatal(err)
	}
	if len(opts.TrustedDeviceToken) != 0 {
		t.Fatal("malformed token attached")
	}
	if !strings.Contains(errOut.String(), "ignored unreadable saved trusted-device credential") || strings.Contains(errOut.String(), "malformed-canary") {
		t.Fatalf("malformed token hint = %q", errOut.String())
	}
	raw := readFileString(t, cfgPath)
	if !strings.Contains(raw, "00malformed-canary") {
		t.Fatal("malformed config token was altered")
	}
}

func TestTrustedDeviceAuthTrustAuditPolicyDenial(t *testing.T) {
	setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{
		Server: "127.0.0.1:1",
		Peers:  map[string]config.Peer{"123456789": {Name: "home", Password: "pw"}},
	})
	policy := writePolicyFile(t, `{"version":1,"read_only":true}`)
	auditPath := filepath.Join(t.TempDir(), "deny-audit.jsonl")
	out, err := runCLI(t, "auth", "trust", "123456789", "--otp", "012345", "--policy", policy, "--audit-log", auditPath)
	if err == nil || !isPolicyError(err) || !strings.Contains(err.Error(), "config_write") {
		t.Fatalf("got err=%v out=%q", err, out)
	}
	if statusExitCode(err) != 1 {
		t.Fatalf("policy denial exit = %d, want 1", statusExitCode(err))
	}
	events := readAuditEvents(t, auditPath)
	if len(events) != 1 || events[0]["action"] != "auth_trust" || events[0]["outcome"] != "denied" {
		t.Fatalf("denial audit = %v", events)
	}
}

func TestTrustedDeviceStatusRefreshesAfterCallbacks(t *testing.T) {
	setupExecTestEnv(t)
	oldToken := trustedToken(0x71)

	t.Run("clear on rejection refreshes saved flag", func(t *testing.T) {
		mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
			if !bytes.Equal(login.GetTrustedDeviceV2Token(), oldToken) {
				return errors.New("status did not send stale token")
			}
			return statusWritePeerMsg(sc, trustedPeerError("2FA Required", true))
		})
		encrypted, err := hbb.EncryptTrustedDeviceToken(oldToken)
		if err != nil {
			t.Fatal(err)
		}
		cfg := mock.config("pw")
		cfg.SetTrustedDevice("123456789", encrypted, mock.scope())
		saveExecTestConfig(t, cfg)
		out, _, err := runStatusCommand(t, "status", "123456789", "--trust-device", "--relay", "--timeout", "2s", "--json")
		if err == nil || statusExitCode(err) != 1 {
			t.Fatalf("status clear exit = %v err=%v out=%s", statusExitCode(err), err, out)
		}
		report := decodeStatusJSON(t, out)
		if report.ProbeErrorCode != "trusted_device_rejected" {
			t.Fatalf("status clear report = %+v", report)
		}
		if report.TrustedDeviceSaved == nil || *report.TrustedDeviceSaved {
			t.Fatalf("status must report cleared credential after failure: %+v", report)
		}
		loaded, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		if _, _, ok := loaded.TrustedDevice("123456789"); ok {
			t.Fatal("explicit --trust-device did not clear rejected credential")
		}
		if len(mock.authRequests()) != 0 {
			t.Fatal("clear-only rejection sent an OTP")
		}
	})

	t.Run("clear failure keeps saved flag and reports clear error", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows does not enforce directory write permissions")
		}
		if os.Geteuid() == 0 {
			t.Skip("root bypasses directory permissions")
		}
		mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
			if !bytes.Equal(login.GetTrustedDeviceV2Token(), oldToken) {
				return errors.New("status did not send stale token")
			}
			return statusWritePeerMsg(sc, trustedPeerError("2FA Required", true))
		})
		encrypted, err := hbb.EncryptTrustedDeviceToken(oldToken)
		if err != nil {
			t.Fatal(err)
		}
		cfg := mock.config("pw")
		cfg.SetTrustedDevice("123456789", encrypted, mock.scope())
		configPath := setupExecTestEnv(t)
		saveExecTestConfig(t, cfg)
		dir := filepath.Dir(configPath)
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		out, _, err := runStatusCommand(t, "status", "123456789", "--trust-device", "--relay", "--timeout", "2s", "--json")
		if err == nil || statusExitCode(err) != 1 {
			t.Fatalf("status clear failure exit = %v err=%v out=%s", statusExitCode(err), err, out)
		}
		_ = os.Chmod(dir, 0o700)
		report := decodeStatusJSON(t, out)
		if report.ProbeErrorCode != "trusted_device_clear_failed" {
			t.Fatalf("status clear failure report = %+v", report)
		}
		if !strings.Contains(report.ProbeError, "could not clear") || strings.Contains(report.ProbeError, "could not store") {
			t.Fatalf("clear failure message = %q", report.ProbeError)
		}
		if report.TrustedDeviceSaved == nil || !*report.TrustedDeviceSaved {
			t.Fatalf("failed clear must still report saved credential: %+v", report)
		}
		loaded, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		if got, _, ok := loaded.TrustedDevice("123456789"); !ok || got != encrypted {
			t.Fatal("failed clear changed stored credential")
		}
		if len(mock.authRequests()) != 0 {
			t.Fatal("clear failure sent an OTP")
		}
	})
}

func TestTrustedDeviceReuseWithTrustDeviceDoesNotEmitSkippedNote(t *testing.T) {
	setupExecTestEnv(t)
	token := trustedToken(0x72)
	mock := newTrustedCLIMock(t, "123456789", trustedReuseHandler(token))
	encrypted, err := hbb.EncryptTrustedDeviceToken(token)
	if err != nil {
		t.Fatal(err)
	}
	cfg := mock.config("pw")
	cfg.SetTrustedDevice("123456789", encrypted, mock.scope())
	configPath := setupExecTestEnv(t)
	saveExecTestConfig(t, cfg)
	before := readFileString(t, configPath)
	out, err := runCLI(t, "doctor", "123456789", "--trust-device", "--relay", "--timeout", "2s")
	if err != nil {
		t.Fatalf("trust-device reuse failed: %v\n%s", err, out)
	}
	if strings.Contains(out, "peer did not require 2FA") {
		t.Fatalf("token reuse emitted skipped note: %q", out)
	}
	if readFileString(t, configPath) != before {
		t.Fatal("token reuse changed config")
	}
}

func TestTrustedDeviceRejectedTokenPolicyAndFallback(t *testing.T) {
	setupExecTestEnv(t)
	oldToken := trustedToken(0x73)
	encrypted, err := hbb.EncryptTrustedDeviceToken(oldToken)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("normal command without trust-device leaves config untouched", func(t *testing.T) {
		mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
			if !bytes.Equal(login.GetTrustedDeviceV2Token(), oldToken) {
				return errors.New("stale token not sent")
			}
			return statusWritePeerMsg(sc, trustedPeerError("2FA Required", true))
		})
		cfg := mock.config("pw")
		cfg.SetTrustedDevice("123456789", encrypted, mock.scope())
		configPath := setupExecTestEnv(t)
		saveExecTestConfig(t, cfg)
		before := readFileString(t, configPath)
		out, err := runCLI(t, "doctor", "123456789", "--relay", "--timeout", "2s")
		if err == nil {
			t.Fatalf("expected rejection error, out=%q", out)
		}
		for _, want := range []string{"--otp", "RDC_OTP", "auth trust", "auth forget"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("rejection error missing %q: %v", want, err)
			}
		}
		if !strings.Contains(out, "re-enroll") || !strings.Contains(out, "auth forget") {
			t.Fatalf("rejection note missing hint: %q", out)
		}
		if readFileString(t, configPath) != before {
			t.Fatal("non-opt-in command modified config")
		}
	})

	t.Run("read-only status OTP fallback leaves config untouched", func(t *testing.T) {
		mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
			if !bytes.Equal(login.GetTrustedDeviceV2Token(), oldToken) {
				return errors.New("stale token not sent")
			}
			if err := statusWritePeerMsg(sc, trustedPeerError("2FA Required", true)); err != nil {
				return err
			}
			msg := &pb.Message{}
			if err := statusReadPeerMsg(sc, msg); err != nil {
				return err
			}
			auth := msg.GetAuth_2Fa()
			if auth == nil || auth.GetCode() != "012345" || auth.GetTrustThisDevice() {
				return errors.New("OTP fallback requested enrollment or wrong code")
			}
			return statusWritePeerMsg(sc, trustedPeerSuccess(nil, false))
		})
		cfg := mock.config("pw")
		cfg.SetTrustedDevice("123456789", encrypted, mock.scope())
		configPath := setupExecTestEnv(t)
		saveExecTestConfig(t, cfg)
		before := readFileString(t, configPath)
		out, errOut, err := runStatusCommand(t, "status", "123456789", "--otp", "012345", "--relay", "--timeout", "2s", "--json")
		if err != nil {
			t.Fatalf("OTP fallback failed: %v\n%s%s", err, out, errOut)
		}
		report := decodeStatusJSON(t, out)
		if !report.OK || report.TrustedDeviceSaved == nil || !*report.TrustedDeviceSaved {
			t.Fatalf("OTP fallback report = %+v", report)
		}
		if !strings.Contains(errOut, "re-enroll") || !strings.Contains(errOut, "auth forget") {
			t.Fatalf("stale rejection note missing hint: %q", errOut)
		}
		if readFileString(t, configPath) != before {
			t.Fatal("read-only status OTP fallback modified config")
		}
	})

	t.Run("scope mismatch omits token and preserves config", func(t *testing.T) {
		mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
			if !login.GetTrustedDeviceV2Supported() || len(login.GetTrustedDeviceV2Token()) != 0 {
				return errors.New("scope-mismatched token was sent")
			}
			if err := statusWritePeerMsg(sc, trustedPeerError("2FA Required", true)); err != nil {
				return err
			}
			msg := &pb.Message{}
			if err := statusReadPeerMsg(sc, msg); err != nil {
				return err
			}
			auth := msg.GetAuth_2Fa()
			if auth == nil || auth.GetCode() != "012345" || auth.GetTrustThisDevice() {
				return errors.New("unexpected Auth2FA after scope mismatch")
			}
			return statusWritePeerMsg(sc, trustedPeerSuccess(nil, false))
		})
		cfg := mock.config("pw")
		cfg.SetTrustedDevice("123456789", encrypted, "v2|other.example:21116|deadbeef")
		configPath := setupExecTestEnv(t)
		saveExecTestConfig(t, cfg)
		before := readFileString(t, configPath)
		out, err := runCLI(t, "doctor", "123456789", "--otp", "012345", "--relay", "--timeout", "2s")
		if err != nil {
			t.Fatalf("scope mismatch login failed: %v\n%s", err, out)
		}
		if readFileString(t, configPath) != before {
			t.Fatal("scope mismatch changed config")
		}
	})

	t.Run("explicit trust-device clears and re-enrolls", func(t *testing.T) {
		newToken := trustedToken(0x74)
		mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
			if !bytes.Equal(login.GetTrustedDeviceV2Token(), oldToken) {
				return errors.New("stale token not sent for re-enrollment")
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
				return errors.New("re-enrollment Auth2FA wrong")
			}
			return statusWritePeerMsg(sc, trustedPeerSuccess(newToken, true))
		})
		cfg := mock.config("pw")
		cfg.SetTrustedDevice("123456789", encrypted, mock.scope())
		saveExecTestConfig(t, cfg)
		out, errOut, err := runStatusCommand(t, "status", "123456789", "--trust-device", "--otp", "012345", "--relay", "--timeout", "2s", "--json")
		if err != nil {
			t.Fatalf("re-enrollment failed: %v\n%s%s", err, out, errOut)
		}
		report := decodeStatusJSON(t, out)
		if !report.OK || report.TrustedDeviceSaved == nil || !*report.TrustedDeviceSaved {
			t.Fatalf("re-enrollment report = %+v", report)
		}
		loaded, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		stored, scope, ok := loaded.TrustedDevice("123456789")
		if !ok || scope != mock.scope() || stored == encrypted {
			t.Fatal("re-enrollment did not replace stored credential")
		}
		decrypted, err := hbb.DecryptTrustedDeviceToken(stored)
		if err != nil || !bytes.Equal(decrypted, newToken) {
			t.Fatal("re-enrollment saved wrong token")
		}
	})

	t.Run("conditional clear preserves newer same-scope token", func(t *testing.T) {
		newToken := trustedToken(0x75)
		newEncrypted, err := hbb.EncryptTrustedDeviceToken(newToken)
		if err != nil {
			t.Fatal(err)
		}
		mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
			if !bytes.Equal(login.GetTrustedDeviceV2Token(), oldToken) {
				return errors.New("stale token not sent")
			}
			if err := config.Update(func(fresh *config.Config) error {
				fresh.SetTrustedDevice("123456789", newEncrypted, m.scope())
				return nil
			}); err != nil {
				return err
			}
			return statusWritePeerMsg(sc, trustedPeerError("2FA Required", true))
		})
		cfg := mock.config("pw")
		cfg.SetTrustedDevice("123456789", encrypted, mock.scope())
		saveExecTestConfig(t, cfg)
		out, err := runCLI(t, "doctor", "123456789", "--trust-device", "--relay", "--timeout", "2s")
		if err == nil || !strings.Contains(err.Error(), "trusted-device") {
			t.Fatalf("expected rejection, got err=%v out=%q", err, out)
		}
		loaded, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		stored, scope, ok := loaded.TrustedDevice("123456789")
		if !ok || stored != newEncrypted || scope != mock.scope() {
			t.Fatalf("newer credential was cleared: %q %q %v", stored, scope, ok)
		}
	})
}

func TestTrustedDeviceAuthForgetPolicyAndSaveFailure(t *testing.T) {
	token := trustedToken(0x76)
	encrypted, err := hbb.EncryptTrustedDeviceToken(token)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("policy denial leaves credential", func(t *testing.T) {
		setupExecTestEnv(t)
		cfg := &config.Config{
			Server: "srv.example",
			Peers: map[string]config.Peer{"123456789": {
				Name: "home", Password: "pw", TrustedDeviceToken: encrypted, TrustedDeviceScope: "v2|srv.example:21116|abc",
			}},
		}
		configPath := setupExecTestEnv(t)
		saveExecTestConfig(t, cfg)
		before := readFileString(t, configPath)
		policy := writePolicyFile(t, `{"version":1,"read_only":true}`)
		auditPath := filepath.Join(t.TempDir(), "forget-deny.jsonl")
		out, err := runCLI(t, "auth", "forget", "123456789", "--policy", policy, "--audit-log", auditPath)
		if err == nil || !isPolicyError(err) || !strings.Contains(err.Error(), "config_write") {
			t.Fatalf("auth forget policy denial = %v out=%q", err, out)
		}
		if readFileString(t, configPath) != before {
			t.Fatal("denied auth forget modified config")
		}
		if events := readAuditEvents(t, auditPath); len(events) != 1 || events[0]["action"] != "auth_forget" || events[0]["outcome"] != "denied" {
			t.Fatalf("auth forget denial audit = %v", events)
		}
	})
	t.Run("save failure reports sanitized error", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows does not enforce directory write permissions")
		}
		if os.Geteuid() == 0 {
			t.Skip("root bypasses directory permissions")
		}
		setupExecTestEnv(t)
		cfg := &config.Config{
			Server: "srv.example",
			Peers: map[string]config.Peer{"123456789": {
				Name: "home", Password: "pw", TrustedDeviceToken: encrypted, TrustedDeviceScope: "v2|srv.example:21116|abc",
			}},
		}
		configPath := setupExecTestEnv(t)
		saveExecTestConfig(t, cfg)
		before := readFileString(t, configPath)
		dir := filepath.Dir(configPath)
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		out, err := runCLI(t, "auth", "forget", "123456789")
		if err == nil || err.Error() != "auth: could not save config" {
			t.Fatalf("auth forget save failure = %v out=%q", err, out)
		}
		if strings.Contains(out+err.Error(), encrypted) {
			t.Fatal("auth forget save failure leaked credential")
		}
		_ = os.Chmod(dir, 0o700)
		if readFileString(t, configPath) != before {
			t.Fatal("failed auth forget changed config")
		}
	})
}

func TestTrustedDeviceAuthTrustWorksWithDebugAndJSON(t *testing.T) {
	setupExecTestEnv(t)
	token := trustedToken(0x77)
	mock := newTrustedCLIMock(t, "123456789", trustedEnrollHandler(token))
	saveExecTestConfig(t, mock.config("pw"))
	t.Setenv("RDC_DEBUG", "1")
	out, err := runCLI(t, "auth", "trust", "123456789", "--otp", "012345", "--relay", "--timeout", "2s", "--json")
	if err != nil {
		t.Fatalf("auth trust with RDC_DEBUG failed: %v\n%s", err, out)
	}
	var result authTrustedDeviceJSON
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("auth trust JSON = %q err=%v", out, err)
	}
	if result.Version != 1 || result.Action != "trust" || result.PeerID != "123456789" || !result.TrustedDeviceSaved {
		t.Fatalf("auth trust JSON result = %+v", result)
	}
	cfgAfter, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	stored, scope, ok := cfgAfter.TrustedDevice("123456789")
	if !ok || scope != mock.scope() {
		t.Fatalf("auth trust with RDC_DEBUG did not save: %q %q %v", stored, scope, ok)
	}
	for _, secret := range []string{hex.EncodeToString(token), base64.StdEncoding.EncodeToString(token), stored, mock.scope()} {
		if strings.Contains(out, secret) {
			t.Fatal("auth trust JSON leaked credential material")
		}
	}
	forgetOut, err := runCLI(t, "auth", "forget", "123456789", "--json")
	if err != nil {
		t.Fatalf("auth forget --json failed: %v\n%s", err, forgetOut)
	}
	var forgetResult authTrustedDeviceJSON
	if err := json.Unmarshal([]byte(forgetOut), &forgetResult); err != nil {
		t.Fatalf("auth forget JSON = %q err=%v", forgetOut, err)
	}
	if forgetResult.Version != 1 || forgetResult.Action != "forget" || forgetResult.PeerID != "123456789" || forgetResult.TrustedDeviceSaved {
		t.Fatalf("auth forget JSON result = %+v", forgetResult)
	}
	if strings.Contains(forgetOut, stored) {
		t.Fatal("auth forget JSON leaked credential")
	}
	againOut, err := runCLI(t, "auth", "forget", "123456789", "--json")
	if err != nil {
		t.Fatalf("repeated auth forget --json failed: %v\n%s", err, againOut)
	}
	if err := json.Unmarshal([]byte(againOut), &forgetResult); err != nil || forgetResult.Action != "forget" || forgetResult.TrustedDeviceSaved {
		t.Fatalf("repeated auth forget JSON = %q err=%v", againOut, err)
	}
}
