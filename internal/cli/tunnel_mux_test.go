package cli

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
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

type tunnelMockSession struct {
	peer  *tunnelMockPeer
	sc    *hbb.SecureConn
	conn  net.Conn
	login *pb.LoginRequest
}

func (s *tunnelMockSession) sendMessage(msg *pb.Message) error {
	data, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	_, err = s.sc.Write(data)
	return err
}

func (s *tunnelMockSession) sendChannel(channel *pb.PortForwardChannel) error {
	return s.sendMessage(&pb.Message{Union: &pb.Message_PortForwardChannel{PortForwardChannel: channel}})
}

func (s *tunnelMockSession) readMessage() (*pb.Message, error) {
	raw, err := s.sc.ReadMessage()
	if err != nil {
		return nil, err
	}
	msg := &pb.Message{}
	if err := proto.Unmarshal(raw, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

type tunnelMockPeerConfig struct {
	features   *pb.Features
	handle     func(*tunnelMockSession) error
	loginError func(n int) string
	loginGate  func(n int) <-chan struct{}
}

type tunnelMockPeer struct {
	ln         net.Listener
	features   *pb.Features
	handle     func(*tunnelMockSession) error
	loginError func(n int) string
	loginGate  func(n int) <-chan struct{}

	mu     sync.Mutex
	logins []*pb.LoginRequest
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

func startTunnelMockPeer(t *testing.T, features *pb.Features, handle func(*tunnelMockSession) error) *tunnelMockPeer {
	t.Helper()
	return startTunnelMockPeerConfig(t, tunnelMockPeerConfig{features: features, handle: handle})
}

func startTunnelMockPeerConfig(t *testing.T, cfg tunnelMockPeerConfig) *tunnelMockPeer {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	peer := &tunnelMockPeer{
		ln:         ln,
		features:   cfg.features,
		handle:     cfg.handle,
		loginError: cfg.loginError,
		loginGate:  cfg.loginGate,
		conns:      make(map[net.Conn]struct{}),
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			peer.mu.Lock()
			peer.conns[conn] = struct{}{}
			peer.mu.Unlock()
			peer.wg.Add(1)
			go func(conn net.Conn) {
				defer peer.wg.Done()
				defer conn.Close()
				defer func() {
					peer.mu.Lock()
					delete(peer.conns, conn)
					peer.mu.Unlock()
				}()
				peer.serve(conn)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		peer.dropConnections()
		done := make(chan struct{})
		go func() {
			peer.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("mock peer sessions did not stop")
		}
	})
	return peer
}

func (p *tunnelMockPeer) addr() string { return p.ln.Addr().String() }

func (p *tunnelMockPeer) serve(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	sc := hbb.NewSecureConn(conn)
	if _, err := sc.ReadMessage(); err != nil {
		return
	}
	hashData, _ := proto.Marshal(&pb.Message{Union: &pb.Message_Hash{Hash: &pb.Hash{Salt: "salt", Challenge: "challenge"}}})
	if _, err := sc.Write(hashData); err != nil {
		return
	}
	raw, err := sc.ReadMessage()
	if err != nil {
		return
	}
	lr := &pb.Message{}
	if err := proto.Unmarshal(raw, lr); err != nil {
		return
	}
	login := lr.GetLoginRequest()
	if login == nil {
		return
	}
	p.mu.Lock()
	p.logins = append(p.logins, login)
	loginNumber := len(p.logins)
	p.mu.Unlock()
	if p.loginGate != nil {
		if release := p.loginGate(loginNumber); release != nil {
			<-release
		}
	}
	response := &pb.LoginResponse{Union: &pb.LoginResponse_PeerInfo{PeerInfo: &pb.PeerInfo{
		Version: "1.5.5", Platform: "Linux", Hostname: "mock", Features: p.features,
	}}}
	if p.loginError != nil {
		if msg := p.loginError(loginNumber); msg != "" {
			response = &pb.LoginResponse{Union: &pb.LoginResponse_Error{Error: msg}}
		}
	}
	respData, _ := proto.Marshal(&pb.Message{Union: &pb.Message_LoginResponse{LoginResponse: response}})
	if _, err := sc.Write(respData); err != nil {
		return
	}
	if response.GetError() != "" {
		return
	}
	if p.handle != nil {
		_ = p.handle(&tunnelMockSession{peer: p, sc: sc, conn: conn, login: login})
	}
}

func (p *tunnelMockPeer) loginRequests() []*pb.LoginRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]*pb.LoginRequest(nil), p.logins...)
}

func (p *tunnelMockPeer) dropConnections() {
	p.mu.Lock()
	conns := make([]net.Conn, 0, len(p.conns))
	for conn := range p.conns {
		conns = append(conns, conn)
	}
	p.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
}

func tunnelMuxEchoSession(s *tunnelMockSession) error {
	for {
		msg, err := s.readMessage()
		if err != nil {
			return nil
		}
		if td := msg.GetTestDelay(); td != nil {
			if !td.GetFromClient() {
				_ = s.sendMessage(&pb.Message{Union: &pb.Message_TestDelay{TestDelay: td}})
			}
			continue
		}
		pfc := msg.GetPortForwardChannel()
		if pfc == nil {
			continue
		}
		switch u := pfc.GetUnion().(type) {
		case *pb.PortForwardChannel_Open:
			id := u.Open.GetChannelId()
			_ = s.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Opened{
				Opened: &pb.PortForwardOpened{ChannelId: id, Success: true, Window: hbb.MuxChannelWindow},
			}})
		case *pb.PortForwardChannel_Data:
			_ = s.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Data{
				Data: &pb.PortForwardData{ChannelId: u.Data.GetChannelId(), Data: u.Data.GetData()},
			}})
		}
	}
}

func tunnelLegacyEchoSession(s *tunnelMockSession) error {
	s.sc.SetRaw()
	buf := make([]byte, 1024)
	for {
		n, err := s.sc.Read(buf)
		if n > 0 {
			if _, werr := s.sc.Write(buf[:n]); werr != nil {
				return nil
			}
		}
		if err != nil {
			return nil
		}
	}
}

type tunnelMappingHarness struct {
	addr      string
	logs      *tunnelSyncBuffer
	mapping   *tunnelMapping
	cancel    context.CancelFunc
	finished  chan struct{}
	stopOnce  sync.Once
	resultErr error
}

func startTunnelMappingHarness(t *testing.T, opts hbb.DialOpts, spec forwardSpec, maxConnections int) *tunnelMappingHarness {
	t.Helper()
	ln := tunnelTestListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	opts.Context = ctx
	mapping := &tunnelMapping{opts: opts, spec: spec}
	logs := &tunnelSyncBuffer{}
	h := &tunnelMappingHarness{
		addr:     ln.Addr().String(),
		logs:     logs,
		mapping:  mapping,
		cancel:   cancel,
		finished: make(chan struct{}),
	}
	go func() {
		defer close(h.finished)
		h.resultErr = serveTunnelListeners(ctx, []tunnelListener{{
			listener: ln,
			handle:   mapping.handle,
		}}, maxConnections, logs)
		closeTunnelMappings([]*tunnelMapping{mapping})
	}()
	t.Cleanup(func() { _ = h.stop(t) })
	return h
}

func (h *tunnelMappingHarness) stop(t *testing.T) error {
	t.Helper()
	h.stopOnce.Do(func() {
		h.cancel()
		select {
		case <-h.finished:
		case <-time.After(3 * time.Second):
			t.Error("tunnel mapping harness did not stop")
		}
	})
	return h.resultErr
}

func tunnelDialLocal(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	return conn
}

func tunnelEchoRoundTrip(t *testing.T, conn net.Conn, payload string) {
	t.Helper()
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("local write: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("local read: %v", err)
	}
	if string(buf) != payload {
		t.Fatalf("echo = %q, want %q", buf, payload)
	}
}

func TestTunnelMuxSharedAcrossAccepts(t *testing.T) {
	peer := startTunnelMockPeer(t, &pb.Features{PortForwardMux: true}, tunnelMuxEchoSession)
	h := startTunnelMappingHarness(t, hbb.DialOpts{
		PeerID: peer.addr(), Yes: true, Timeout: 2 * time.Second,
	}, forwardSpec{host: "localhost", port: 22}, 8)

	for _, payload := range []string{"first", "second"} {
		conn := tunnelDialLocal(t, h.addr)
		tunnelEchoRoundTrip(t, conn, payload)
		conn.Close()
	}
	logins := peer.loginRequests()
	if len(logins) != 1 {
		t.Fatalf("logins = %d, want 1 shared mux login", len(logins))
	}
	pf := logins[0].GetPortForward()
	if pf == nil || !pf.GetMultiplex() || pf.GetHost() != "localhost" || pf.GetPort() != 22 {
		t.Fatalf("login PortForward = %+v", pf)
	}
	if err := h.stop(t); !errors.Is(err, context.Canceled) {
		t.Fatalf("serve returned %v, want context.Canceled", err)
	}
	if h.mapping.mux != nil {
		t.Fatal("mapping mux not cleared on shutdown")
	}
}

func TestTunnelLegacyLatchProbeThenLegacyLogins(t *testing.T) {
	for _, tc := range []struct {
		name     string
		features *pb.Features
	}{
		{"nil features", nil},
		{"mux false", &pb.Features{PortForwardMux: false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := startTunnelMockPeer(t, tc.features, tunnelLegacyEchoSession)
			h := startTunnelMappingHarness(t, hbb.DialOpts{
				PeerID: peer.addr(), Yes: true, Timeout: 2 * time.Second,
			}, forwardSpec{host: "localhost", port: 22}, 8)
			conn := tunnelDialLocal(t, h.addr)
			tunnelEchoRoundTrip(t, conn, "probe")
			conn.Close()
			time.Sleep(30 * time.Millisecond)
			conn = tunnelDialLocal(t, h.addr)
			tunnelEchoRoundTrip(t, conn, "legacy")
			conn.Close()
			logins := peer.loginRequests()
			if len(logins) != 2 {
				t.Fatalf("logins = %d, want 2", len(logins))
			}
			first := logins[0].GetPortForward()
			second := logins[1].GetPortForward()
			if first == nil || !first.GetMultiplex() {
				t.Fatalf("first probe multiplex = %+v, want true", first)
			}
			if second == nil || second.GetMultiplex() {
				t.Fatalf("second legacy multiplex = %+v, want false", second)
			}
			_ = h.stop(t)
		})
	}
}

func TestTunnelMuxDeathReprobes(t *testing.T) {
	peer := startTunnelMockPeer(t, &pb.Features{PortForwardMux: true}, tunnelMuxEchoSession)
	h := startTunnelMappingHarness(t, hbb.DialOpts{
		PeerID: peer.addr(), Yes: true, Timeout: 2 * time.Second,
	}, forwardSpec{host: "localhost", port: 22}, 8)
	conn := tunnelDialLocal(t, h.addr)
	tunnelEchoRoundTrip(t, conn, "before-drop")
	conn.Close()
	time.Sleep(40 * time.Millisecond)
	peer.dropConnections()
	deadline := time.Now().Add(time.Second)
	for {
		h.mapping.mu.Lock()
		dead := h.mapping.mux == nil || func() bool {
			select {
			case <-h.mapping.mux.Done():
				return true
			default:
				return false
			}
		}()
		h.mapping.mu.Unlock()
		if dead {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("mux did not die after peer connection drop")
		}
		time.Sleep(10 * time.Millisecond)
	}
	conn = tunnelDialLocal(t, h.addr)
	tunnelEchoRoundTrip(t, conn, "after-drop")
	conn.Close()
	logins := peer.loginRequests()
	if len(logins) != 2 {
		t.Fatalf("logins = %d, want 2 after re-probe", len(logins))
	}
	for i, login := range logins {
		pf := login.GetPortForward()
		if pf == nil || !pf.GetMultiplex() {
			t.Fatalf("login %d multiplex = %+v, want true", i, pf)
		}
	}
	_ = h.stop(t)
}

func TestTunnelMuxChannelRefusalLoggedAndListenerUsable(t *testing.T) {
	var opens atomic.Int32
	peer := startTunnelMockPeer(t, &pb.Features{PortForwardMux: true}, func(s *tunnelMockSession) error {
		for {
			msg, err := s.readMessage()
			if err != nil {
				return nil
			}
			pfc := msg.GetPortForwardChannel()
			if pfc == nil {
				continue
			}
			switch u := pfc.GetUnion().(type) {
			case *pb.PortForwardChannel_Open:
				id := u.Open.GetChannelId()
				if opens.Add(1) == 1 {
					_ = s.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Opened{
						Opened: &pb.PortForwardOpened{ChannelId: id, Success: false, Message: "Port forward target not authorized"},
					}})
					continue
				}
				_ = s.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Opened{
					Opened: &pb.PortForwardOpened{ChannelId: id, Success: true, Window: hbb.MuxChannelWindow},
				}})
			case *pb.PortForwardChannel_Data:
				_ = s.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Data{
					Data: &pb.PortForwardData{ChannelId: u.Data.GetChannelId(), Data: u.Data.GetData()},
				}})
			}
		}
	})
	h := startTunnelMappingHarness(t, hbb.DialOpts{
		PeerID: peer.addr(), Yes: true, Timeout: 2 * time.Second,
	}, forwardSpec{host: "localhost", port: 22}, 8)
	first := tunnelDialLocal(t, h.addr)
	buf := make([]byte, 1)
	if _, err := first.Read(buf); err == nil {
		t.Fatal("refused local connection remained open")
	}
	first.Close()
	waitTunnelString(t, h.logs, "tunnel: Port forward target not authorized")
	second := tunnelDialLocal(t, h.addr)
	tunnelEchoRoundTrip(t, second, "still-up")
	second.Close()
	if logins := peer.loginRequests(); len(logins) != 1 {
		t.Fatalf("logins = %d, want 1 (no legacy fallback on channel refusal)", len(logins))
	}
	_ = h.stop(t)
}

func TestTunnelMuxMaxConnectionsIntegration(t *testing.T) {
	peer := startTunnelMockPeer(t, &pb.Features{PortForwardMux: true}, tunnelMuxEchoSession)
	h := startTunnelMappingHarness(t, hbb.DialOpts{
		PeerID: peer.addr(), Yes: true, Timeout: 2 * time.Second,
	}, forwardSpec{host: "localhost", port: 22}, 1)
	first := tunnelDialLocal(t, h.addr)
	tunnelEchoRoundTrip(t, first, "held")
	second := tunnelDialLocal(t, h.addr)
	second.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if n, err := second.Read(b[:]); err == nil || n != 0 {
		t.Fatalf("excess connection remained open: n=%d err=%v", n, err)
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("timed out waiting for excess connection to be closed")
	}
	second.Close()
	waitTunnelString(t, h.logs, "max connections (1) reached")
	if logins := peer.loginRequests(); len(logins) != 1 {
		t.Fatalf("logins = %d, want 1", len(logins))
	}
	first.Close()
	time.Sleep(50 * time.Millisecond)
	third := tunnelDialLocal(t, h.addr)
	tunnelEchoRoundTrip(t, third, "again")
	third.Close()
	if logins := peer.loginRequests(); len(logins) != 1 {
		t.Fatalf("logins = %d after third accept, want shared 1", len(logins))
	}
	_ = h.stop(t)
}

func TestTunnelMuxShutdownAndProbeCancel(t *testing.T) {
	t.Run("active channel shutdown waits", func(t *testing.T) {
		peer := startTunnelMockPeer(t, &pb.Features{PortForwardMux: true}, tunnelMuxEchoSession)
		h := startTunnelMappingHarness(t, hbb.DialOpts{
			PeerID: peer.addr(), Yes: true, Timeout: 2 * time.Second,
		}, forwardSpec{host: "localhost", port: 22}, 8)
		conn := tunnelDialLocal(t, h.addr)
		tunnelEchoRoundTrip(t, conn, "active")
		err := h.stop(t)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("serve returned %v, want context.Canceled", err)
		}
		conn.SetReadDeadline(time.Now().Add(time.Second))
		var b [1]byte
		if _, err := conn.Read(b[:]); err == nil {
			t.Fatal("local connection remained open after shutdown")
		}
		conn.Close()
		h.mapping.mu.Lock()
		mux := h.mapping.mux
		h.mapping.mu.Unlock()
		if mux != nil {
			t.Fatal("mapping retained mux after shutdown")
		}
	})

	t.Run("cancel while probing", func(t *testing.T) {
		ln := tunnelTestListener(t)
		defer ln.Close()
		accepted := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			sc := hbb.NewSecureConn(conn)
			if _, err := sc.ReadMessage(); err != nil {
				return
			}
			hashData, _ := proto.Marshal(&pb.Message{Union: &pb.Message_Hash{Hash: &pb.Hash{Salt: "salt", Challenge: "challenge"}}})
			if _, err := sc.Write(hashData); err != nil {
				return
			}
			if _, err := sc.ReadMessage(); err != nil {
				return
			}
			close(accepted)
			for {
				if _, err := sc.ReadMessage(); err != nil {
					return
				}
			}
		}()
		h := startTunnelMappingHarness(t, hbb.DialOpts{
			PeerID: ln.Addr().String(), Yes: true, Timeout: 5 * time.Second,
		}, forwardSpec{host: "localhost", port: 22}, 4)
		conn := tunnelDialLocal(t, h.addr)
		defer conn.Close()
		select {
		case <-accepted:
		case <-time.After(2 * time.Second):
			t.Fatal("probe did not reach peer")
		}
		start := time.Now()
		err := h.stop(t)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("serve returned %v, want context.Canceled", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("shutdown took %v", elapsed)
		}
		if strings.Contains(h.logs.String(), "tunnel:") {
			t.Fatalf("canceled probe logged error: %q", h.logs.String())
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("peer handler did not observe probe connection close")
		}
	})
}

func TestTunnelMuxAuditStartFinishUnchanged(t *testing.T) {
	isolateCLITest(t)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("RDC_AUDIT_LOG", auditPath)
	root := newRootWithoutExit()
	root.SetArgs([]string{"tunnel", "127.0.0.1:21118", "-L", "0:localhost:22", "--yes", "--timeout", "100ms"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	root.SetContext(ctx)
	done := make(chan error, 1)
	go func() { done <- root.Execute() }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		data, _ := os.ReadFile(auditPath)
		if strings.Contains(string(data), `"action":"tunnel_start"`) {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("tunnel_start audit event not written: %q", string(data))
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled tunnel returned nil")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("tunnel did not stop on cancel")
	}
	events := readAuditEvents(t, auditPath)
	starts, finishes := 0, 0
	for _, event := range events {
		switch event["action"] {
		case "tunnel_start":
			starts++
		case "tunnel_finish":
			finishes++
			if event["outcome"] != "failure" {
				t.Fatalf("tunnel_finish outcome = %v, want failure", event["outcome"])
			}
		}
	}
	if starts != 1 || finishes != 1 {
		t.Fatalf("audit events start=%d finish=%d, events=%v", starts, finishes, events)
	}
}

func newRootWithoutExit() *cobra.Command {
	root := NewRootCmd()
	root.SilenceErrors = true
	root.SilenceUsage = true
	return root
}

func TestTunnelMuxPolicyDeniedBeforeDial(t *testing.T) {
	isolateCLITest(t)
	cfg := &config.Config{Peers: map[string]config.Peer{"123456789": {}}, Tags: map[string][]string{}}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RDC_POLICY", writePolicyFile(t, `{"version":1,"allow_tunnel":false,"allow_insecure":true}`))
	ln := tunnelTestListener(t)
	defer ln.Close()
	if err := ln.(*net.TCPListener).SetDeadline(time.Now().Add(80 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	root := newRootWithoutExit()
	root.SetArgs([]string{"tunnel", ln.Addr().String(), "-L", "0:localhost:22", "--yes"})
	err := root.Execute()
	if err == nil || !strings.Contains(err.Error(), "tunnel") || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("policy denial error = %v", err)
	}
	if conn, err := ln.Accept(); err == nil {
		conn.Close()
		t.Fatal("policy denial dialed the peer")
	}
}

type tunnelBlockedLoginPeer struct {
	addr     string
	blocked  <-chan struct{}
	closed   <-chan struct{}
	listener net.Listener
}

func startBlockedTunnelLoginPeer(t *testing.T) *tunnelBlockedLoginPeer {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	blocked := make(chan struct{})
	closed := make(chan struct{})
	var blockOnce, closeOnce sync.Once
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		sc := hbb.NewSecureConn(conn)
		if _, err := sc.ReadMessage(); err != nil {
			return
		}
		hashData, _ := proto.Marshal(&pb.Message{Union: &pb.Message_Hash{Hash: &pb.Hash{Salt: "salt", Challenge: "challenge"}}})
		if _, err := sc.Write(hashData); err != nil {
			return
		}
		if _, err := sc.ReadMessage(); err != nil {
			return
		}
		blockOnce.Do(func() { close(blocked) })
		for {
			if _, err := sc.ReadMessage(); err != nil {
				closeOnce.Do(func() { close(closed) })
				return
			}
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return &tunnelBlockedLoginPeer{addr: ln.Addr().String(), blocked: blocked, closed: closed, listener: ln}
}

type tunnelAcceptErrorListener struct {
	addr      net.Addr
	first     chan net.Conn
	fail      <-chan struct{}
	closed    chan struct{}
	closeOnce sync.Once
}

func newTunnelAcceptErrorListener(conn net.Conn, fail <-chan struct{}) *tunnelAcceptErrorListener {
	first := make(chan net.Conn, 1)
	first <- conn
	return &tunnelAcceptErrorListener{
		addr:   &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
		first:  first,
		fail:   fail,
		closed: make(chan struct{}),
	}
}

func (l *tunnelAcceptErrorListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.first:
		return conn, nil
	default:
	}
	select {
	case <-l.fail:
		return nil, errors.New("injected accept error")
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *tunnelAcceptErrorListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *tunnelAcceptErrorListener) Addr() net.Addr { return l.addr }

func TestTunnelListenerChildCancelAbortsBlockedDial(t *testing.T) {
	for _, tc := range []struct {
		name   string
		legacy bool
	}{
		{"probe", false},
		{"legacy", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := startBlockedTunnelLoginPeer(t)
			clientSide, serverSide := net.Pipe()
			defer clientSide.Close()
			failCh := make(chan struct{})
			ln := newTunnelAcceptErrorListener(serverSide, failCh)
			defer ln.Close()
			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			opts := hbb.DialOpts{
				PeerID:   peer.addr,
				Yes:      true,
				Password: "pw",
				Timeout:  5 * time.Second,
				Context:  parent,
			}
			mapping := &tunnelMapping{
				opts:   opts,
				spec:   forwardSpec{host: "localhost", port: 22},
				legacy: tc.legacy,
			}
			logs := &tunnelSyncBuffer{}
			result := make(chan error, 1)
			go func() {
				result <- serveTunnelListeners(parent, []tunnelListener{{
					listener: ln,
					handle:   mapping.handle,
				}}, 4, logs)
			}()
			select {
			case <-peer.blocked:
			case <-time.After(2 * time.Second):
				t.Fatal("dial did not reach blocked login")
			}
			start := time.Now()
			close(failCh)
			select {
			case err := <-result:
				if err == nil || !strings.Contains(err.Error(), "injected accept error") {
					t.Fatalf("serve error = %v, want injected accept error", err)
				}
				if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
					t.Fatalf("shutdown after accept error took %v", elapsed)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("serve did not stop after accept error while dial blocked")
			}
			select {
			case <-peer.closed:
			case <-time.After(time.Second):
				t.Fatal("blocked dial connection was not aborted by listener child cancel")
			}
			if parent.Err() != nil {
				t.Fatal("test parent context was canceled unexpectedly")
			}
			if strings.Contains(logs.String(), "tunnel:") {
				t.Fatalf("canceled handler logged error: %q", logs.String())
			}
		})
	}
}

func TestTunnelConcurrentFailedProbeSingleflight(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int32
	firstAccepted := make(chan struct{}, 1)
	release := make(chan struct{})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			n := accepted.Add(1)
			if n == 1 {
				firstAccepted <- struct{}{}
				<-release
			}
			conn.Close()
		}
	}()
	h := startTunnelMappingHarness(t, hbb.DialOpts{
		PeerID:  ln.Addr().String(),
		Yes:     true,
		Timeout: 3 * time.Second,
	}, forwardSpec{host: "localhost", port: 22}, 8)

	const clients = 3
	conns := make([]net.Conn, 0, clients)
	for i := 0; i < clients; i++ {
		conns = append(conns, tunnelDialLocal(t, h.addr))
	}
	select {
	case <-firstAccepted:
	case <-time.After(2 * time.Second):
		t.Fatal("probe did not dial peer")
	}
	time.Sleep(150 * time.Millisecond)
	close(release)
	for _, conn := range conns {
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [1]byte
		if n, err := conn.Read(b[:]); err == nil || n != 0 {
			t.Fatalf("failed probe connection stayed open: n=%d err=%v", n, err)
		}
		conn.Close()
	}
	time.Sleep(150 * time.Millisecond)
	if got := accepted.Load(); got != 1 {
		t.Fatalf("probe dials = %d, want 1 shared failed probe", got)
	}

	// A later accept must retry the probe rather than latching the failure.
	retry := tunnelDialLocal(t, h.addr)
	defer retry.Close()
	deadline := time.Now().Add(2 * time.Second)
	for accepted.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("later accept did not retry probe after failure")
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = h.stop(t)
}

func TestTunnelMuxFailedAndReplacedTrackedForShutdown(t *testing.T) {
	peer := startTunnelMockPeer(t, &pb.Features{PortForwardMux: true}, tunnelMuxEchoSession)
	h := startTunnelMappingHarness(t, hbb.DialOpts{
		PeerID: peer.addr(), Yes: true, Timeout: 2 * time.Second,
	}, forwardSpec{host: "localhost", port: 22}, 8)
	conn := tunnelDialLocal(t, h.addr)
	tunnelEchoRoundTrip(t, conn, "first-mux")
	conn.Close()
	h.mapping.mu.Lock()
	mux1 := h.mapping.mux
	h.mapping.mu.Unlock()
	if mux1 == nil {
		t.Fatal("first accept did not create mux")
	}
	peer.dropConnections()
	select {
	case <-mux1.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("first mux did not die after peer drop")
	}
	deadline := time.Now().Add(time.Second)
	for {
		h.mapping.mu.Lock()
		cleared := h.mapping.mux == nil
		_, tracked := h.mapping.muxes[mux1]
		h.mapping.mu.Unlock()
		if cleared && !tracked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("failed mux was not cleared and joined")
		}
		time.Sleep(10 * time.Millisecond)
	}
	conn = tunnelDialLocal(t, h.addr)
	tunnelEchoRoundTrip(t, conn, "second-mux")
	conn.Close()
	h.mapping.mu.Lock()
	mux2 := h.mapping.mux
	h.mapping.mu.Unlock()
	if mux2 == nil || mux2 == mux1 {
		t.Fatalf("replacement mux = %p, old = %p", mux2, mux1)
	}
	if err := h.stop(t); !errors.Is(err, context.Canceled) {
		t.Fatalf("serve returned %v, want context.Canceled", err)
	}
	h.mapping.mu.Lock()
	remaining := len(h.mapping.muxes)
	mux := h.mapping.mux
	h.mapping.mu.Unlock()
	if remaining != 0 || mux != nil {
		t.Fatalf("mapping retained muxes after shutdown: tracked=%d mux=%v", remaining, mux)
	}
}
