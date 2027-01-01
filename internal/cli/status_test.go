package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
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

	"google.golang.org/protobuf/proto"

	"github.com/4nkitd/rustdesk-cli/internal/config"
	"github.com/4nkitd/rustdesk-cli/internal/hbb"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func setupStatusEnv(t *testing.T) string {
	t.Helper()
	configPath := setupExecTestEnv(t)
	home := filepath.Dir(configPath)
	t.Setenv("USERPROFILE", home)
	t.Setenv("RDC_DEBUG", "")
	return configPath
}

func runStatusCommand(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	root := NewRootCmd()
	root.SilenceUsage = true
	root.SilenceErrors = true
	var out, errOut bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), errOut.String(), err
}

func statusExitCode(err error) int {
	if err == nil {
		return 0
	}
	var usage *UsageError
	if errors.As(err, &usage) {
		return 2
	}
	var status interface{ ExitCode() int }
	if errors.As(err, &status) {
		return status.ExitCode()
	}
	return 1
}

func decodeStatusJSON(t *testing.T, out string) statusJSON {
	t.Helper()
	var report statusJSON
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("invalid status JSON %q: %v", out, err)
	}
	return report
}

func statusHintLines(out string) []string {
	_, hints, ok := strings.Cut(out, "Hints:\n")
	if !ok {
		return nil
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimSuffix(hints, "\n"), "\n") {
		if strings.HasPrefix(line, "- ") {
			lines = append(lines, strings.TrimPrefix(line, "- "))
		}
	}
	return lines
}

func requireStatusHints(t *testing.T, out string, wants ...string) []string {
	t.Helper()
	hints := statusHintLines(out)
	if len(hints) < 1 || len(hints) > 4 {
		t.Fatalf("status hints = %d, want 1-4:\n%s", len(hints), out)
	}
	joined := strings.Join(hints, "\n")
	for _, want := range wants {
		if !strings.Contains(joined, want) {
			t.Errorf("status hints missing %q:\n%s", want, joined)
		}
	}
	return hints
}

func waitStatusCounter(t *testing.T, value *atomic.Int32, want int32, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if value.Load() == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("counter = %d, want %d", value.Load(), want)
}

func requireStatusKeyOrder(t *testing.T, out string, keys ...string) {
	t.Helper()
	last := -1
	for _, key := range keys {
		pos := strings.Index(out, key)
		if pos < 0 {
			t.Fatalf("status output missing %q:\n%s", key, out)
		}
		if pos <= last {
			t.Fatalf("status key %q out of order:\n%s", key, out)
		}
		last = pos
	}
}

func writeStatusGUIToken(t *testing.T, home, token string) {
	t.Helper()
	dir := filepath.Join(home, ".config", "rustdesk")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	body := "[options]\naccess_token = '" + token + "'\n"
	if err := os.WriteFile(filepath.Join(dir, "RustDesk_local.toml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

type statusDirectPeer struct {
	listener   net.Listener
	loginError string
	t          *testing.T
	tcpConns   atomic.Int32
	probeConns atomic.Int32
	wg         sync.WaitGroup
	stopOnce   sync.Once
	mu         sync.Mutex
	err        error
}

func newStatusDirectPeer(t *testing.T, loginError string) *statusDirectPeer {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	peer := &statusDirectPeer{listener: listener, loginError: loginError, t: t}
	peer.wg.Add(1)
	go peer.serve()
	t.Cleanup(peer.stop)
	return peer
}

func (p *statusDirectPeer) addr() string { return p.listener.Addr().String() }

func (p *statusDirectPeer) serve() {
	defer p.wg.Done()
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				p.fail(fmt.Errorf("status mock peer accept: %w", err))
			}
			return
		}
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			p.handle(conn)
		}()
	}
}

func (p *statusDirectPeer) handle(conn net.Conn) {
	defer conn.Close()
	p.tcpConns.Add(1)
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	sc := hbb.NewSecureConn(conn)
	if _, err := sc.ReadMessage(); err != nil {
		return
	}
	p.probeConns.Add(1)
	if err := statusWritePeerMsg(sc, &pb.Message{Union: &pb.Message_Hash{Hash: &pb.Hash{Salt: "status-salt", Challenge: "status-challenge"}}}); err != nil {
		p.fail(fmt.Errorf("status mock peer hash: %w", err))
		return
	}
	var login pb.Message
	if err := statusReadPeerMsg(sc, &login); err != nil {
		p.fail(fmt.Errorf("status mock peer login: %w", err))
		return
	}
	if login.GetLoginRequest() == nil {
		p.fail(errors.New("status mock peer expected a login request"))
		return
	}
	response := &pb.LoginResponse{Union: &pb.LoginResponse_PeerInfo{PeerInfo: &pb.PeerInfo{
		Version: "1.4.1", Platform: "Linux", Hostname: "status-direct-host",
	}}}
	if p.loginError != "" {
		response.Union = &pb.LoginResponse_Error{Error: p.loginError}
	}
	if err := statusWritePeerMsg(sc, &pb.Message{Union: &pb.Message_LoginResponse{LoginResponse: response}}); err != nil {
		p.fail(fmt.Errorf("status mock peer login response: %w", err))
	}
}

func (p *statusDirectPeer) fail(err error) {
	if err == nil {
		return
	}
	p.mu.Lock()
	if p.err == nil {
		p.err = err
	}
	p.mu.Unlock()
}

func (p *statusDirectPeer) stop() {
	p.stopOnce.Do(func() {
		p.listener.Close()
		p.wg.Wait()
		p.mu.Lock()
		err := p.err
		p.mu.Unlock()
		if err != nil {
			p.t.Errorf("%v", err)
		}
	})
}

type statusMockRendezvous struct {
	addr       string
	key        string
	peerID     string
	online     bool
	t          *testing.T
	rendezvous net.Listener
	peer       net.Listener
	wg         sync.WaitGroup
	stopOnce   sync.Once
	mu         sync.Mutex
	err        error
}

func newStatusMockRendezvous(t *testing.T, peerID string, online bool) *statusMockRendezvous {
	t.Helper()
	rendezvous, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	peer, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		rendezvous.Close()
		t.Fatal(err)
	}
	serverPublic, serverPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerPublic, peerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerIdentity, err := statusSignedIdentity(serverPrivate, peerID, peerPublic)
	if err != nil {
		t.Fatal(err)
	}
	mock := &statusMockRendezvous{
		addr: rendezvous.Addr().String(), key: base64.StdEncoding.EncodeToString(serverPublic),
		peerID: peerID, online: online, t: t, rendezvous: rendezvous, peer: peer,
	}
	mock.wg.Add(2)
	go func() {
		defer mock.wg.Done()
		mock.serveRendezvous(peer.Addr().String(), peerIdentity)
	}()
	go func() {
		defer mock.wg.Done()
		mock.servePeer(peerPrivate)
	}()
	t.Cleanup(mock.stop)
	return mock
}

func (m *statusMockRendezvous) serveRendezvous(peerAddr string, peerIdentity []byte) {
	for {
		conn, err := m.rendezvous.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				m.fail(fmt.Errorf("status mock rendezvous accept: %w", err))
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
				m.fail(fmt.Errorf("status mock rendezvous read: %w", err))
				return
			}
			switch {
			case msg.GetOnlineRequest() != nil:
				peers := msg.GetOnlineRequest().GetPeers()
				states := make([]byte, (len(peers)+7)/8)
				if m.online {
					for i, peer := range peers {
						if peer == m.peerID {
							states[i/8] |= 0x01 << (7 - i%8)
						}
					}
				}
				resp := &pb.RendezvousMessage{Union: &pb.RendezvousMessage_OnlineResponse{OnlineResponse: &pb.OnlineResponse{States: states}}}
				if err := statusWriteRendezvous(conn, resp); err != nil {
					m.fail(fmt.Errorf("status mock online response: %w", err))
				}
			case msg.GetPunchHoleRequest() != nil:
				if msg.GetPunchHoleRequest().GetId() != m.peerID {
					m.fail(fmt.Errorf("status mock unexpected punch peer %q", msg.GetPunchHoleRequest().GetId()))
					return
				}
				resp := &pb.RendezvousMessage{Union: &pb.RendezvousMessage_RelayResponse{RelayResponse: &pb.RelayResponse{
					RelayServer: peerAddr, Uuid: "status-relay", Union: &pb.RelayResponse_Pk{Pk: peerIdentity},
				}}}
				if err := statusWriteRendezvous(conn, resp); err != nil {
					m.fail(fmt.Errorf("status mock relay response: %w", err))
				}
			default:
				m.fail(fmt.Errorf("status mock unexpected rendezvous request %T", msg.GetUnion()))
			}
		}()
	}
}

func (m *statusMockRendezvous) servePeer(peerPrivate ed25519.PrivateKey) {
	for {
		conn, err := m.peer.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				m.fail(fmt.Errorf("status mock peer accept: %w", err))
			}
			return
		}
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			relay, err := statusReadRendezvous(conn)
			if err != nil {
				m.fail(fmt.Errorf("status mock peer read relay: %w", err))
				return
			}
			if relay.GetRequestRelay().GetId() != m.peerID {
				m.fail(fmt.Errorf("status mock unexpected relay peer %q", relay.GetRequestRelay().GetId()))
				return
			}
			keyPair, err := hbb.GenerateKeyPair()
			if err != nil {
				m.fail(err)
				return
			}
			identity, err := statusSignedIdentity(peerPrivate, m.peerID, keyPair.Pub)
			if err != nil {
				m.fail(err)
				return
			}
			sc := hbb.NewSecureConn(conn)
			if err := statusWritePeerMsg(sc, &pb.Message{Union: &pb.Message_SignedId{SignedId: &pb.SignedId{Id: identity}}}); err != nil {
				m.fail(fmt.Errorf("status mock signed id: %w", err))
				return
			}
			var message pb.Message
			if err := statusReadPeerMsg(sc, &message); err != nil {
				m.fail(fmt.Errorf("status mock public key: %w", err))
				return
			}
			publicKey := message.GetPublicKey()
			if publicKey == nil {
				m.fail(errors.New("status mock expected public key exchange"))
				return
			}
			key, err := hbb.DecryptSymmetricKey(publicKey.GetSymmetricValue(), publicKey.GetAsymmetricValue(), keyPair.Priv)
			if err != nil {
				m.fail(fmt.Errorf("status mock key exchange: %w", err))
				return
			}
			sc.SetKey(key)
			if err := statusWritePeerMsg(sc, &pb.Message{Union: &pb.Message_Hash{Hash: &pb.Hash{Salt: "status-salt", Challenge: "status-challenge"}}}); err != nil {
				m.fail(fmt.Errorf("status mock hash: %w", err))
				return
			}
			message.Reset()
			if err := statusReadPeerMsg(sc, &message); err != nil {
				m.fail(fmt.Errorf("status mock login: %w", err))
				return
			}
			if message.GetLoginRequest() == nil {
				m.fail(errors.New("status mock expected login request"))
				return
			}
			resp := &pb.Message{Union: &pb.Message_LoginResponse{LoginResponse: &pb.LoginResponse{
				Union: &pb.LoginResponse_PeerInfo{PeerInfo: &pb.PeerInfo{
					Version: "1.4.1", Platform: "Linux", Hostname: "status-relay-host",
					Features: &pb.Features{Terminal: true},
				}},
			}}}
			if err := statusWritePeerMsg(sc, resp); err != nil {
				m.fail(fmt.Errorf("status mock login response: %w", err))
			}
		}()
	}
}

func (m *statusMockRendezvous) fail(err error) {
	if err == nil {
		return
	}
	m.mu.Lock()
	if m.err == nil {
		m.err = err
	}
	m.mu.Unlock()
}

func (m *statusMockRendezvous) stop() {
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

func statusSignedIdentity(private ed25519.PrivateKey, id string, public []byte) ([]byte, error) {
	data, err := proto.Marshal(&pb.IdPk{Id: id, Pk: public})
	if err != nil {
		return nil, err
	}
	return append(ed25519.Sign(private, data), data...), nil
}

func statusReadRendezvous(conn net.Conn) (*pb.RendezvousMessage, error) {
	var buf []byte
	tmp := make([]byte, 4096)
	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if frame, ok := hbb.DecodeFrame(&buf); ok {
				msg := &pb.RendezvousMessage{}
				if err := proto.Unmarshal(frame, msg); err != nil {
					return nil, err
				}
				return msg, nil
			}
		}
		if err != nil {
			return nil, err
		}
	}
}

func statusWriteRendezvous(conn net.Conn, msg *pb.RendezvousMessage) error {
	data, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	frame := hbb.Encode(data)
	for len(frame) > 0 {
		n, err := conn.Write(frame)
		if err != nil {
			return err
		}
		frame = frame[n:]
	}
	return nil
}

func statusReadPeerMsg(sc *hbb.SecureConn, msg *pb.Message) error {
	raw, err := sc.ReadMessage()
	if err != nil {
		return err
	}
	return proto.Unmarshal(raw, msg)
}

func statusWritePeerMsg(sc *hbb.SecureConn, msg *pb.Message) error {
	data, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	_, err = sc.Write(data)
	return err
}

func TestStatusLocalOnly(t *testing.T) {
	configPath := setupStatusEnv(t)
	home := filepath.Dir(configPath)
	configBytes := []byte("[peers.\"123456789\"]\nname = \"home-pc\"\npassword = \"status-local-secret\"\n\n[peers.\"987654321\"]\nname = \"work-pc\"\n\n[tags]\n\"123456789\" = [\"prod\", \"windows\"]\n")
	if err := os.WriteFile(configPath, configBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		if err := os.Chmod(configPath, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeStatusGUIToken(t, home, "status-gui-token-secret")
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")

	out, errOut, err := runStatusCommand(t, "status", "--audit-log", auditPath)
	if err != nil {
		t.Fatalf("status failed: %v\n%s%s", err, out, errOut)
	}
	requireStatusKeyOrder(t, out,
		"version: "+version, "config_path: "+configPath, "config: ok",
		"config_present: true", "config_regular: true", "config_parse: ok",
		"gui_login: found", "peer_count: 2", "Hints:\n")
	if strings.Contains(out, "peer_id:") || strings.Contains(out, "reachable:") || strings.Contains(out, "probe:") {
		t.Fatalf("local-only status reported peer fields:\n%s", out)
	}
	requireStatusHints(t, out)
	for _, secret := range []string{"status-local-secret", "status-gui-token-secret"} {
		if strings.Contains(out+errOut, secret) {
			t.Fatalf("status exposed secret %q:\n%s%s", secret, out, errOut)
		}
	}

	again, againErr, err := runStatusCommand(t, "status")
	if err != nil {
		t.Fatalf("second status failed: %v\n%s%s", err, again, againErr)
	}
	if again != out {
		t.Fatalf("local-only status output is not deterministic:\nfirst:\n%s\nsecond:\n%s", out, again)
	}

	events := readAuditEvents(t, auditPath)
	if len(events) != 2 || events[0]["action"] != "status" || events[0]["outcome"] != "started" ||
		events[1]["action"] != "status" || events[1]["outcome"] != "success" {
		t.Fatalf("local status audit events = %v", events)
	}

	jsonOut, _, err := runStatusCommand(t, "status", "--json")
	if err != nil {
		t.Fatalf("status --json failed: %v\n%s", err, jsonOut)
	}
	if strings.Count(jsonOut, "\n") != 1 {
		t.Fatalf("status --json must emit one object: %q", jsonOut)
	}
	report := decodeStatusJSON(t, jsonOut)
	if report.Version != 1 || !report.OK || report.CLIVersion != version || report.ConfigPath != configPath {
		t.Fatalf("unexpected status JSON header: %+v", report)
	}
	if report.Config.Path != configPath || report.Config.State != "ok" || !report.Config.Present || !report.Config.Regular || report.Config.Parse != "ok" {
		t.Fatalf("unexpected config status: %+v", report.Config)
	}
	if !report.GUILogin || report.PeerCount == nil || *report.PeerCount != 2 {
		t.Fatalf("unexpected local status JSON: %+v", report)
	}
	if report.PeerID != "" || report.TargetKind != "" || report.Reachable != "" || report.Probe != "" {
		t.Fatalf("local-only JSON included peer fields: %+v", report)
	}
	if len(report.Hints) < 1 || len(report.Hints) > 4 {
		t.Fatalf("status JSON hints = %d, want 1-4", len(report.Hints))
	}
	if strings.Contains(jsonOut, "status-local-secret") || strings.Contains(jsonOut, "status-gui-token-secret") {
		t.Fatalf("status JSON exposed a secret: %s", jsonOut)
	}
	after, err := os.ReadFile(configPath)
	if err != nil || !bytes.Equal(after, configBytes) {
		t.Fatalf("status changed the config file: %v\n%s", err, after)
	}
}

func TestStatusConfigStates(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		configPath := setupStatusEnv(t)
		out, errOut, err := runStatusCommand(t, "status")
		if err != nil {
			t.Fatalf("status failed: %v\n%s%s", err, out, errOut)
		}
		requireStatusKeyOrder(t, out, "config: missing", "config_present: false", "config_regular: false", "config_parse: missing", "gui_login: not found", "peer_count: 0", "Hints:\n")
		requireStatusHints(t, out, "rdcli devices", "rdcli status <ref>")
		jsonOut, _, err := runStatusCommand(t, "status", "--json")
		if err != nil {
			t.Fatalf("status --json failed: %v", err)
		}
		report := decodeStatusJSON(t, jsonOut)
		if report.Config.State != "missing" || report.Config.Present || report.Config.Regular || report.Config.Parse != "missing" ||
			report.PeerCount == nil || *report.PeerCount != 0 || report.Config.Path != configPath {
			t.Fatalf("unexpected missing-config JSON: %+v", report)
		}
	})

	t.Run("parse error", func(t *testing.T) {
		configPath := setupStatusEnv(t)
		body := "[peers.\"123456789\"]\npassword = \"parse-secret-sentinel\"\nallow_insecure = maybe\n"
		if err := os.WriteFile(configPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS == "windows" {
			if err := os.Chmod(configPath, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		out, errOut, err := runStatusCommand(t, "status")
		if code := statusExitCode(err); code != 1 || !isSilentExit(err) {
			t.Fatalf("status exit = %d (err=%v), want silent exit 1\n%s%s", code, err, out, errOut)
		}
		requireStatusKeyOrder(t, out, "config: parse error", "config_present: true", "config_regular: true", "config_parse: failed", "peer_count: unknown", "Hints:\n")
		requireStatusHints(t, out, "rdcli config check")
		if strings.Contains(out+errOut, "parse-secret-sentinel") {
			t.Fatalf("status leaked config contents:\n%s%s", out, errOut)
		}
		jsonOut, _, err := runStatusCommand(t, "status", "--json")
		if code := statusExitCode(err); code != 1 {
			t.Fatalf("status --json exit = %d, want 1 (err=%v)", code, err)
		}
		report := decodeStatusJSON(t, jsonOut)
		if report.Config.State != "parse error" || report.Config.Parse != "failed" || report.PeerCount != nil || report.OK {
			t.Fatalf("unexpected parse-error JSON: %+v", report)
		}
		if strings.Contains(jsonOut, "parse-secret-sentinel") {
			t.Fatalf("status JSON leaked config contents: %s", jsonOut)
		}
	})

	t.Run("permissions too open", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Unix permission bits are not enforced on Windows")
		}
		configPath := setupStatusEnv(t)
		if err := os.WriteFile(configPath, []byte("server = \"\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(configPath, 0o644); err != nil {
			t.Fatal(err)
		}
		out, _, err := runStatusCommand(t, "status")
		if code := statusExitCode(err); code != 1 || !isSilentExit(err) {
			t.Fatalf("status exit = %d (err=%v), want silent exit 1\n%s", code, err, out)
		}
		if !strings.Contains(out, "config: permissions too open; run: chmod 600 "+configPath) ||
			!strings.Contains(out, "config_regular: true") || !strings.Contains(out, "config_parse: skipped") {
			t.Fatalf("unexpected permission status:\n%s", out)
		}
		requireStatusHints(t, out, "rdcli config check", "chmod 600")
		jsonOut, _, err := runStatusCommand(t, "status", "--json")
		if code := statusExitCode(err); code != 1 {
			t.Fatalf("status --json exit = %d, want 1 (err=%v)", code, err)
		}
		if report := decodeStatusJSON(t, jsonOut); report.OK {
			t.Fatalf("permission problem reported ok: true: %s", jsonOut)
		}
	})
}

func TestStatusOfflinePeerMetadataAndSecrets(t *testing.T) {
	for _, run := range []struct {
		name string
		args []string
	}{
		{name: "plain", args: []string{"-c", "home-pc", "status", "--timeout", "2s"}},
		{name: "json", args: []string{"status", "home-pc", "--json", "--timeout", "2s"}},
	} {
		t.Run(run.name, func(t *testing.T) {
			configPath := setupStatusEnv(t)
			mock := newStatusMockRendezvous(t, "123456789", false)
			secret := "status-peer-secret-sentinel"
			cfg := &config.Config{
				Server: mock.addr,
				Peers:  map[string]config.Peer{"123456789": {Name: "home-pc", Password: secret}},
				Tags:   map[string][]string{"123456789": {"prod", "windows"}},
			}
			saveExecTestConfig(t, cfg)
			before, err := os.ReadFile(configPath)
			if err != nil {
				t.Fatal(err)
			}

			out, errOut, err := runStatusCommand(t, run.args...)
			if code := statusExitCode(err); code != 1 {
				t.Fatalf("offline status exit = %d, want 1 (err=%v)\n%s%s", code, err, out, errOut)
			}
			if !isSilentExit(err) {
				t.Fatalf("offline status returned %v, want silent exit 1", err)
			}
			if strings.Contains(out+errOut, secret) {
				t.Fatalf("status exposed saved password:\n%s%s", out, errOut)
			}
			if run.name == "plain" {
				requireStatusKeyOrder(t, out,
					"peer_id: 123456789", "peer_name: home-pc", "password_saved: yes",
					"allow_insecure: false", "tags: prod, windows", "target_kind: rustdesk-id",
					"reachable: offline", "reach_latency_ms: ", "probe: skipped",
					"probe_reason: offline", "Hints:\n")
				requireStatusHints(t, out, "rdcli ping 123456789", "rdcli doctor 123456789")
				if strings.Contains(out, "probe_stage:") || strings.Contains(out, "probe_transport:") {
					t.Fatalf("skipped probe reported probe details:\n%s", out)
				}
			} else {
				report := decodeStatusJSON(t, out)
				if report.Version != 1 || report.OK || report.ConfigPath != configPath || report.PeerCount == nil || *report.PeerCount != 1 {
					t.Fatalf("unexpected offline JSON header: %+v", report)
				}
				if report.PeerID != "123456789" || report.PeerName != "home-pc" || report.PasswordSaved == nil || !*report.PasswordSaved ||
					report.AllowInsecure == nil || *report.AllowInsecure || report.TargetKind != "rustdesk-id" ||
					strings.Join(report.Tags, ",") != "prod,windows" {
					t.Fatalf("unexpected peer metadata JSON: %+v", report)
				}
				if report.Reachable != "offline" || report.ReachLatencyMS == nil || report.Probe != "skipped" || report.ProbeReason != "offline" {
					t.Fatalf("unexpected reachability JSON: %+v", report)
				}
				if len(report.Hints) < 1 || len(report.Hints) > 4 {
					t.Fatalf("hints = %v, want 1-4", report.Hints)
				}
			}
			mock.stop()
			after, err := os.ReadFile(configPath)
			if err != nil || !bytes.Equal(after, before) {
				t.Fatalf("status changed config file: %v", err)
			}
		})
	}
}

func TestStatusOnlinePeerProbe(t *testing.T) {
	configPath := setupStatusEnv(t)
	mock := newStatusMockRendezvous(t, "123456789", true)
	secret := "status-online-secret-sentinel"
	cfg := &config.Config{
		Server: mock.addr,
		Key:    mock.key,
		Peers:  map[string]config.Peer{"123456789": {Name: "home-pc", Password: secret}},
		Tags:   map[string][]string{"123456789": {"prod", "windows"}},
	}
	saveExecTestConfig(t, cfg)
	before, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}

	out, errOut, err := runStatusCommand(t, "status", "home-pc", "--relay", "--timeout", "2s", "--json")
	if err != nil {
		t.Fatalf("online status failed: %v\n%s%s", err, out, errOut)
	}
	if strings.Contains(out+errOut, secret) {
		t.Fatalf("online status exposed secret:\n%s%s", out, errOut)
	}
	report := decodeStatusJSON(t, out)
	if report.Version != 1 || !report.OK || report.PeerID != "123456789" || report.PeerName != "home-pc" ||
		report.PasswordSaved == nil || !*report.PasswordSaved || report.AllowInsecure == nil || *report.AllowInsecure ||
		report.TargetKind != "rustdesk-id" || strings.Join(report.Tags, ",") != "prod,windows" {
		t.Fatalf("unexpected online status JSON: %+v", report)
	}
	if report.Reachable != "online" || report.ReachLatencyMS == nil || report.Probe != "ok" ||
		report.ProbeStage != "complete" || report.ProbeTransport != "relay" ||
		report.ProbeSecured == nil || !*report.ProbeSecured ||
		report.ProbePlatform == nil || *report.ProbePlatform != "Linux" ||
		report.ProbeHostname == nil || *report.ProbeHostname != "status-relay-host" ||
		report.ProbeVersion == nil || *report.ProbeVersion != "1.4.1" ||
		report.ProbeErrorCode != "" || report.ProbeError != "" {
		t.Fatalf("unexpected probe result JSON: %+v", report)
	}
	if len(report.Hints) < 1 || len(report.Hints) > 4 {
		t.Fatalf("hints = %v, want 1-4", report.Hints)
	}
	joinedHints := strings.Join(report.Hints, "\n")
	if !strings.Contains(joinedHints, "rdcli info 123456789 --json") || !strings.Contains(joinedHints, "rdcli doctor 123456789") {
		t.Fatalf("unexpected success hints: %v", report.Hints)
	}

	plain, plainErr, err := runStatusCommand(t, "status", "home-pc", "--relay", "--timeout", "2s")
	if err != nil {
		t.Fatalf("plain online status failed: %v\n%s%s", err, plain, plainErr)
	}
	requireStatusKeyOrder(t, plain,
		"reachable: online", "reach_latency_ms: ", "probe: ok", "probe_stage: complete",
		"probe_transport: relay", "probe_secured: true", "probe_elapsed_ms: ",
		"probe_platform: Linux", "probe_hostname: status-relay-host", "probe_version: 1.4.1", "Hints:\n")
	if strings.Contains(plain+plainErr, secret) {
		t.Fatalf("plain online status exposed secret:\n%s%s", plain, plainErr)
	}
	requireStatusHints(t, plain, "rdcli info 123456789 --json", "rdcli doctor 123456789")

	mock.stop()
	after, err := os.ReadFile(configPath)
	if err != nil || !bytes.Equal(after, before) {
		t.Fatalf("status changed config file: %v", err)
	}
}

func TestStatusDirectConsent(t *testing.T) {
	t.Run("refused without consent", func(t *testing.T) {
		setupStatusEnv(t)
		peer := newStatusDirectPeer(t, "")
		secret := "status-direct-secret"
		saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{
			peer.addr(): {Name: "loopback", Password: secret},
		}})
		out, errOut, err := runStatusCommand(t, "status", "loopback", "--timeout", "2s")
		if err != nil {
			t.Fatalf("refused direct status exit = %v, want 0\n%s%s", err, out, errOut)
		}
		requireStatusKeyOrder(t, out,
			"peer_id: "+peer.addr(), "peer_name: loopback", "password_saved: yes",
			"allow_insecure: false", "target_kind: direct-ip", "reachable: online",
			"probe: skipped", "probe_reason: insecure_consent_required", "Hints:\n")
		requireStatusHints(t, out, "--yes", "allow_insecure = true")
		if strings.Contains(out+errOut, secret) {
			t.Fatalf("refused direct status exposed secret:\n%s%s", out, errOut)
		}
		if strings.Contains(out, "probe_stage:") || strings.Contains(out, "probe_transport:") {
			t.Fatalf("refused direct status ran probe details:\n%s", out)
		}
		waitStatusCounter(t, &peer.tcpConns, 1, time.Second)
		peer.stop()
		if got := peer.probeConns.Load(); got != 0 {
			t.Fatalf("probe connections = %d, want 0 without consent", got)
		}
		if got := peer.tcpConns.Load(); got != 1 {
			t.Fatalf("TCP connections = %d, want 1 reachability dial", got)
		}
	})

	t.Run("allowed by config", func(t *testing.T) {
		configPath := setupStatusEnv(t)
		peer := newStatusDirectPeer(t, "")
		secret := "status-direct-allowed-secret"
		saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{
			peer.addr(): {Name: "loopback", Password: secret, AllowInsecure: true},
		}})
		before, err := os.ReadFile(configPath)
		if err != nil {
			t.Fatal(err)
		}
		out, errOut, err := runStatusCommand(t, "status", "loopback", "--timeout", "2s", "--json")
		if err != nil {
			t.Fatalf("allowed direct status failed: %v\n%s%s", err, out, errOut)
		}
		if strings.Contains(out+errOut, secret) {
			t.Fatalf("allowed direct status exposed secret:\n%s%s", out, errOut)
		}
		report := decodeStatusJSON(t, out)
		if !report.OK || report.PeerID != peer.addr() || report.TargetKind != "direct-ip" ||
			report.AllowInsecure == nil || !*report.AllowInsecure ||
			report.Reachable != "online" || report.Probe != "ok" ||
			report.ProbeStage != "complete" || report.ProbeTransport != "direct" ||
			report.ProbeSecured == nil || *report.ProbeSecured ||
			report.ProbePlatform == nil || *report.ProbePlatform != "Linux" ||
			report.ProbeHostname == nil || *report.ProbeHostname != "status-direct-host" ||
			report.ProbeVersion == nil || *report.ProbeVersion != "1.4.1" {
			t.Fatalf("unexpected allowed direct JSON: %+v", report)
		}
		waitStatusCounter(t, &peer.probeConns, 1, time.Second)
		waitStatusCounter(t, &peer.tcpConns, 2, time.Second)
		peer.stop()
		if got := peer.probeConns.Load(); got != 1 {
			t.Fatalf("probe connections = %d, want 1", got)
		}
		if got := peer.tcpConns.Load(); got != 2 {
			t.Fatalf("TCP connections = %d, want reachability plus probe", got)
		}
		after, err := os.ReadFile(configPath)
		if err != nil || !bytes.Equal(after, before) {
			t.Fatalf("direct status changed config file: %v", err)
		}
	})

	t.Run("allowed by --yes", func(t *testing.T) {
		setupStatusEnv(t)
		peer := newStatusDirectPeer(t, "")
		saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{
			peer.addr(): {Name: "loopback"},
		}})
		out, errOut, err := runStatusCommand(t, "status", "--yes", "loopback", "--timeout", "2s", "--json")
		if err != nil {
			t.Fatalf("--yes direct status failed: %v\n%s%s", err, out, errOut)
		}
		report := decodeStatusJSON(t, out)
		if !report.OK || report.Probe != "ok" || report.ProbeTransport != "direct" || report.ProbeSecured == nil || *report.ProbeSecured {
			t.Fatalf("unexpected --yes direct JSON: %+v", report)
		}
		peer.stop()
	})

	t.Run("probe failure", func(t *testing.T) {
		setupStatusEnv(t)
		peer := newStatusDirectPeer(t, "Wrong Password")
		saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{
			peer.addr(): {Name: "loopback", AllowInsecure: true},
		}})
		out, errOut, err := runStatusCommand(t, "status", "loopback", "--timeout", "2s")
		if code := statusExitCode(err); code != 1 {
			t.Fatalf("failed probe exit = %d, want 1 (err=%v)\n%s%s", code, err, out, errOut)
		}
		if !isSilentExit(err) {
			t.Fatalf("failed probe returned %v, want silent exit 1", err)
		}
		requireStatusKeyOrder(t, out,
			"reachable: online", "probe: failed", "probe_stage: authenticate",
			"probe_transport: direct", "probe_secured: false", "probe_error_code: login_rejected", "Hints:\n")
		requireStatusHints(t, out, "rdcli connect "+peer.addr())
		peer.stop()
	})
}

func TestStatusPolicyDenial(t *testing.T) {
	t.Run("insecure policy denies dial", func(t *testing.T) {
		setupStatusEnv(t)
		peer := newStatusDirectPeer(t, "")
		secret := "status-policy-secret"
		saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{
			peer.addr(): {Name: "loopback", Password: secret, AllowInsecure: true},
		}})
		policy := writePolicyFile(t, `{"version":1}`)
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		out, errOut, err := runStatusCommand(t, "status", "loopback", "--policy", policy, "--audit-log", auditPath, "--json")
		if err == nil || !isPolicyError(err) || !strings.Contains(err.Error(), "insecure") {
			t.Fatalf("policy denial error = %v\n%s%s", err, out, errOut)
		}
		if code := statusExitCode(err); code != 1 {
			t.Fatalf("policy denial exit = %d, want 1", code)
		}
		var failure errorJSON
		if jsonErr := json.Unmarshal([]byte(out), &failure); jsonErr != nil {
			t.Fatalf("invalid policy error JSON %q: %v", out, jsonErr)
		}
		if failure.Version != 1 || failure.Success || !strings.Contains(failure.Error, "insecure") {
			t.Fatalf("unexpected policy error JSON: %+v", failure)
		}
		if strings.Contains(out+errOut, secret) {
			t.Fatalf("policy denial exposed secret:\n%s%s", out, errOut)
		}
		events := readAuditEvents(t, auditPath)
		if len(events) != 1 || events[0]["action"] != "status" || events[0]["outcome"] != "denied" || events[0]["peer_id"] != peer.addr() {
			t.Fatalf("policy denial audit events = %v", events)
		}
		time.Sleep(20 * time.Millisecond)
		peer.stop()
		if got := peer.tcpConns.Load(); got != 0 {
			t.Fatalf("policy-denied status made %d connections", got)
		}
	})

	t.Run("peer policy denies before network", func(t *testing.T) {
		setupStatusEnv(t)
		peer := newStatusDirectPeer(t, "")
		saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{
			peer.addr(): {Name: "loopback"},
		}})
		policy := writePolicyFile(t, `{"version":1,"allowed_peers":["999999999"]}`)
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		out, _, err := runStatusCommand(t, "status", "loopback", "--policy", policy, "--audit-log", auditPath, "--json")
		if err == nil || !isPolicyError(err) || !strings.Contains(err.Error(), "not allowed by policy") {
			t.Fatalf("peer policy denial error = %v\n%s", err, out)
		}
		var failure errorJSON
		if jsonErr := json.Unmarshal([]byte(out), &failure); jsonErr != nil {
			t.Fatalf("invalid peer policy error JSON %q: %v", out, jsonErr)
		}
		if failure.Version != 1 || failure.Success || !strings.Contains(failure.Error, "not allowed by policy") {
			t.Fatalf("unexpected peer policy error JSON: %+v", failure)
		}
		events := readAuditEvents(t, auditPath)
		if len(events) != 1 || events[0]["action"] != "status" || events[0]["outcome"] != "denied" || events[0]["peer_id"] != peer.addr() {
			t.Fatalf("peer policy audit events = %v", events)
		}
		time.Sleep(20 * time.Millisecond)
		peer.stop()
		if got := peer.tcpConns.Load(); got != 0 {
			t.Fatalf("peer-policy-denied status made %d connections", got)
		}
	})
}

func TestStatusUsageErrors(t *testing.T) {
	setupStatusEnv(t)
	out, _, err := runStatusCommand(t, "status", "one", "two")
	var usage *UsageError
	if !errors.As(err, &usage) {
		t.Fatalf("two refs error = %v, want usage error\n%s", err, out)
	}
	if code := statusExitCode(err); code != 2 {
		t.Fatalf("two refs exit = %d, want 2", code)
	}

	jsonOut, _, err := runStatusCommand(t, "status", "unknown ref!", "--json")
	if err == nil || statusExitCode(err) != 2 {
		t.Fatalf("unknown ref exit = %d, err = %v\n%s", statusExitCode(err), err, jsonOut)
	}
	var failure errorJSON
	if jsonErr := json.Unmarshal([]byte(jsonOut), &failure); jsonErr != nil {
		t.Fatalf("invalid usage error JSON %q: %v", jsonOut, jsonErr)
	}
	if failure.Version != 1 || failure.Success || !strings.Contains(failure.Error, "unknown machine reference") {
		t.Fatalf("unexpected usage error JSON: %+v", failure)
	}
}

func TestStatusHelpDescribesScopeAndLimits(t *testing.T) {
	cmd := newStatusCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	if err := cmd.Help(); err != nil {
		t.Fatal(err)
	}
	help := out.String()
	for _, want := range []string{
		"status", "read-only", "config", "reachability", "not guarantees",
		"does not test", "secrets", "--timeout",
	} {
		if !strings.Contains(help, want) {
			t.Errorf("status help missing %q:\n%s", want, help)
		}
	}
	root := NewRootCmd()
	var rootOut bytes.Buffer
	root.SetOut(&rootOut)
	root.SetErr(&rootOut)
	root.SetArgs([]string{"status", "--help"})
	if err := root.Execute(); err != nil {
		t.Fatalf("status --help: %v", err)
	}
	for _, want := range []string{"--json", "--timeout"} {
		if !strings.Contains(rootOut.String(), want) {
			t.Errorf("status root help missing inherited flag %q:\n%s", want, rootOut.String())
		}
	}
}
