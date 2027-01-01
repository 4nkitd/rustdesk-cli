package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/4nkitd/rustdesk-cli/internal/config"
	"github.com/4nkitd/rustdesk-cli/internal/hbb"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func tunnelTrustedPeerSuccess(token []byte, features *pb.Features) *pb.Message {
	return &pb.Message{Union: &pb.Message_LoginResponse{LoginResponse: &pb.LoginResponse{
		Union: &pb.LoginResponse_PeerInfo{PeerInfo: &pb.PeerInfo{
			Version: "1.5.5", Platform: "Linux", Hostname: "tunnel-trusted-host",
			Features: features,
		}},
		TrustedDeviceV2Supported: true,
		TrustedDeviceV2Token:     token,
	}}}
}

func tunnelMuxTrustedExchange(sc *hbb.SecureConn) error {
	for {
		msg := &pb.Message{}
		if err := statusReadPeerMsg(sc, msg); err != nil {
			return nil
		}
		if td := msg.GetTestDelay(); td != nil {
			if !td.GetFromClient() {
				if err := statusWritePeerMsg(sc, &pb.Message{Union: &pb.Message_TestDelay{TestDelay: td}}); err != nil {
					return err
				}
			}
			continue
		}
		pfc := msg.GetPortForwardChannel()
		if pfc == nil {
			continue
		}
		switch u := pfc.GetUnion().(type) {
		case *pb.PortForwardChannel_Open:
			if err := statusWritePeerMsg(sc, &pb.Message{Union: &pb.Message_PortForwardChannel{PortForwardChannel: &pb.PortForwardChannel{
				Union: &pb.PortForwardChannel_Opened{Opened: &pb.PortForwardOpened{
					ChannelId: u.Open.GetChannelId(), Success: true, Window: hbb.MuxChannelWindow,
				}},
			}}}); err != nil {
				return err
			}
		case *pb.PortForwardChannel_Data:
			if err := statusWritePeerMsg(sc, &pb.Message{Union: &pb.Message_PortForwardChannel{PortForwardChannel: &pb.PortForwardChannel{
				Union: &pb.PortForwardChannel_Data{Data: &pb.PortForwardData{
					ChannelId: u.Data.GetChannelId(), Data: u.Data.GetData(),
				}},
			}}}); err != nil {
				return err
			}
		}
	}
}

func tunnelLegacyTrustedExchange(sc *hbb.SecureConn) error {
	sc.SetRaw()
	buf := make([]byte, 1024)
	for {
		n, err := sc.Read(buf)
		if n > 0 {
			if _, werr := sc.Write(buf[:n]); werr != nil {
				return nil
			}
		}
		if err != nil {
			return nil
		}
	}
}

func tunnelTestCommand(t *testing.T, flags ...string) *cobra.Command {
	t.Helper()
	cmd := newTunnelCmd()
	registerCommonFlags(cmd)
	if err := cmd.ParseFlags(flags); err != nil {
		t.Fatal(err)
	}
	return cmd
}

func startTunnelDialerHarness(t *testing.T, dialer tunnelDialer, spec forwardSpec, maxConnections int) *tunnelMappingHarness {
	t.Helper()
	ln := tunnelTestListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	mapping := &tunnelMapping{dialer: dialer, spec: spec}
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

func TestTunnelTrustedDeviceMuxReuseAndReprobe(t *testing.T) {
	setupExecTestEnv(t)
	token := trustedToken(0x85)
	mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
		if !bytes.Equal(login.GetTrustedDeviceV2Token(), token) || !login.GetTrustedDeviceV2Supported() {
			return errors.New("mux tunnel login did not reuse stored token")
		}
		pf := login.GetPortForward()
		if pf == nil || !pf.GetMultiplex() {
			return errors.New("mux tunnel login did not request multiplex")
		}
		if err := statusWritePeerMsg(sc, tunnelTrustedPeerSuccess(nil, &pb.Features{PortForwardMux: true})); err != nil {
			return err
		}
		return tunnelMuxTrustedExchange(sc)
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
	cmd := tunnelTestCommand(t, "--trust-device", "--relay", "--timeout", "2s")
	dialer, err := newConfiguredTunnelDialer(cmd, "123456789", "pw", true)
	if err != nil {
		t.Fatal(err)
	}
	h := startTunnelDialerHarness(t, dialer, forwardSpec{host: "localhost", port: 22}, 8)
	conn := tunnelDialLocal(t, h.addr)
	tunnelEchoRoundTrip(t, conn, "mux-one")
	conn.Close()
	time.Sleep(30 * time.Millisecond)
	h.mapping.mu.Lock()
	mux := h.mapping.mux
	h.mapping.mu.Unlock()
	if mux == nil {
		t.Fatal("mapping did not establish a mux")
	}
	_ = mux.Close()
	_ = mux.Wait()
	deadline := time.Now().Add(time.Second)
	for {
		h.mapping.mu.Lock()
		cleared := h.mapping.mux == nil
		h.mapping.mu.Unlock()
		if cleared {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("mapping mux not cleared after close")
		}
		time.Sleep(time.Millisecond)
	}
	conn = tunnelDialLocal(t, h.addr)
	tunnelEchoRoundTrip(t, conn, "mux-two")
	conn.Close()
	logins := mock.loginRequests()
	if len(logins) != 2 {
		t.Fatalf("mux re-probe logins = %d, want 2", len(logins))
	}
	for i, login := range logins {
		if !bytes.Equal(login.GetTrustedDeviceV2Token(), token) || !login.GetPortForward().GetMultiplex() {
			t.Fatalf("mux login %d did not reuse token and multiplex", i)
		}
	}
	if len(mock.authRequests()) != 0 {
		t.Fatal("mux token reuse sent an OTP")
	}
	if readFileString(t, configPath) != before {
		t.Fatal("mux token reuse modified config")
	}
	_ = h.stop(t)
}

func TestTunnelTrustedDeviceLegacyAcceptsReuseToken(t *testing.T) {
	setupExecTestEnv(t)
	token := trustedToken(0x86)
	mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
		if !bytes.Equal(login.GetTrustedDeviceV2Token(), token) || !login.GetTrustedDeviceV2Supported() {
			return errors.New("legacy tunnel login did not reuse stored token")
		}
		pf := login.GetPortForward()
		if pf == nil {
			return errors.New("legacy tunnel login missing port forward")
		}
		if err := statusWritePeerMsg(sc, tunnelTrustedPeerSuccess(nil, nil)); err != nil {
			return err
		}
		return tunnelLegacyTrustedExchange(sc)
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
	cmd := tunnelTestCommand(t, "--relay", "--timeout", "2s")
	dialer, err := newConfiguredTunnelDialer(cmd, "123456789", "pw", false)
	if err != nil {
		t.Fatal(err)
	}
	h := startTunnelDialerHarness(t, dialer, forwardSpec{host: "localhost", port: 22}, 8)
	for _, payload := range []string{"probe", "legacy"} {
		conn := tunnelDialLocal(t, h.addr)
		tunnelEchoRoundTrip(t, conn, payload)
		conn.Close()
		time.Sleep(30 * time.Millisecond)
	}
	logins := mock.loginRequests()
	if len(logins) != 2 {
		t.Fatalf("legacy logins = %d, want 2", len(logins))
	}
	if !logins[0].GetPortForward().GetMultiplex() || logins[1].GetPortForward().GetMultiplex() {
		t.Fatalf("legacy probe/login multiplex flags = %v / %v", logins[0].GetPortForward().GetMultiplex(), logins[1].GetPortForward().GetMultiplex())
	}
	for i, login := range logins {
		if !bytes.Equal(login.GetTrustedDeviceV2Token(), token) {
			t.Fatalf("legacy login %d did not reuse token", i)
		}
	}
	if len(mock.authRequests()) != 0 {
		t.Fatal("legacy token reuse sent an OTP")
	}
	if readFileString(t, configPath) != before {
		t.Fatal("legacy token reuse modified config")
	}
	_ = h.stop(t)
}

func TestTunnelTrustedDeviceEnrollmentMultiMappingAndReprobe(t *testing.T) {
	setupExecTestEnv(t)
	token := trustedToken(0x87)
	var tokenIssued atomic.Bool
	var mu sync.Mutex
	var logins []*pb.LoginRequest
	var auths int
	mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
		mu.Lock()
		logins = append(logins, login)
		mu.Unlock()
		issued := tokenIssued.Load()
		if issued {
			if !bytes.Equal(login.GetTrustedDeviceV2Token(), token) {
				return errors.New("later tunnel login did not reuse enrolled token")
			}
			if err := statusWritePeerMsg(sc, tunnelTrustedPeerSuccess(nil, &pb.Features{PortForwardMux: true})); err != nil {
				return err
			}
			return tunnelMuxTrustedExchange(sc)
		}
		if len(login.GetTrustedDeviceV2Token()) != 0 {
			return errors.New("first enrollment login sent an unexpected token")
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
			return errors.New("tunnel enrollment Auth2FA did not request trusted device")
		}
		mu.Lock()
		auths++
		mu.Unlock()
		tokenIssued.Store(true)
		if err := statusWritePeerMsg(sc, tunnelTrustedPeerSuccess(token, &pb.Features{PortForwardMux: true})); err != nil {
			return err
		}
		return tunnelMuxTrustedExchange(sc)
	})
	saveExecTestConfig(t, mock.config("pw"))
	cmd := tunnelTestCommand(t, "--trust-device", "--otp", "012345", "--relay", "--timeout", "3s")
	dialer, err := newConfiguredTunnelDialer(cmd, "123456789", "pw", true)
	if err != nil {
		t.Fatal(err)
	}
	// Two mappings share one dialer and enroll/reuse the same credential.
	h1 := startTunnelDialerHarness(t, dialer, forwardSpec{host: "localhost", port: 22}, 8)
	h2 := startTunnelDialerHarness(t, dialer, forwardSpec{host: "localhost", port: 23}, 8)
	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	for i, h := range []*tunnelMappingHarness{h1, h2} {
		wg.Add(1)
		go func(i int, h *tunnelMappingHarness) {
			defer wg.Done()
			conn, err := net.Dial("tcp4", h.addr)
			if err != nil {
				errCh <- err
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			payload := []byte("mapping-" + string(rune('a'+i)))
			if _, err := conn.Write(payload); err != nil {
				errCh <- err
				return
			}
			buf := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, buf); err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(buf, payload) {
				errCh <- errors.New("mapping echo mismatch")
			}
		}(i, h)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	mu.Lock()
	loginCount := len(logins)
	authCount := auths
	mu.Unlock()
	if authCount != 1 {
		t.Fatalf("enrollment Auth2FA count = %d, want 1", authCount)
	}
	if loginCount != 2 {
		t.Fatalf("multi-mapping logins = %d, want 2", loginCount)
	}
	loaded, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	stored, scope, ok := loaded.TrustedDevice("123456789")
	if !ok || scope != mock.scope() {
		t.Fatalf("enrolled token not saved: %q %q %v", stored, scope, ok)
	}
	decrypted, err := hbb.DecryptTrustedDeviceToken(stored)
	if err != nil || !bytes.Equal(decrypted, token) {
		t.Fatalf("saved token = %x, %v", decrypted, err)
	}
	// Close both muxes and ensure a re-probe reuses the stored token without
	// another enrollment/OTP.
	for _, h := range []*tunnelMappingHarness{h1, h2} {
		h.mapping.mu.Lock()
		mux := h.mapping.mux
		h.mapping.mu.Unlock()
		if mux == nil {
			t.Fatal("mapping did not establish a mux")
		}
		_ = mux.Close()
		_ = mux.Wait()
		deadline := time.Now().Add(time.Second)
		for {
			h.mapping.mu.Lock()
			cleared := h.mapping.mux == nil
			h.mapping.mu.Unlock()
			if cleared {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("mapping mux not cleared after close")
			}
			time.Sleep(time.Millisecond)
		}
	}
	conn := tunnelDialLocal(t, h1.addr)
	tunnelEchoRoundTrip(t, conn, "reprobe")
	conn.Close()
	mu.Lock()
	loginCount = len(logins)
	authCount = auths
	last := logins[len(logins)-1]
	mu.Unlock()
	if loginCount != 3 || authCount != 1 {
		t.Fatalf("after re-probe logins=%d auths=%d, want 3/1", loginCount, authCount)
	}
	if !bytes.Equal(last.GetTrustedDeviceV2Token(), token) {
		t.Fatal("re-probe did not reuse enrolled token")
	}
	_ = h1.stop(t)
	_ = h2.stop(t)
}

func TestTunnelLegacyConsumesOTPOnlyOnce(t *testing.T) {
	setupExecTestEnv(t)
	var auths atomic.Int32
	var logins atomic.Int32
	mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
		n := logins.Add(1)
		if !login.GetTrustedDeviceV2Supported() || len(login.GetTrustedDeviceV2Token()) != 0 {
			return errors.New("unexpected trusted-device login fields")
		}
		if err := statusWritePeerMsg(sc, trustedPeerError("2FA Required", true)); err != nil {
			return err
		}
		if n > 1 {
			return nil
		}
		msg := &pb.Message{}
		if err := statusReadPeerMsg(sc, msg); err != nil {
			return err
		}
		auth := msg.GetAuth_2Fa()
		if auth == nil || auth.GetCode() != "012345" || auth.GetTrustThisDevice() {
			return errors.New("first legacy connection did not send expected OTP")
		}
		auths.Add(1)
		if err := statusWritePeerMsg(sc, tunnelTrustedPeerSuccess(nil, nil)); err != nil {
			return err
		}
		return tunnelLegacyTrustedExchange(sc)
	})
	configPath := setupExecTestEnv(t)
	saveExecTestConfig(t, mock.config("pw"))
	cmd := tunnelTestCommand(t, "--otp", "012345", "--relay", "--timeout", "2s")
	dialer, err := newConfiguredTunnelDialer(cmd, "123456789", "pw", false)
	if err != nil {
		t.Fatal(err)
	}
	h := startTunnelDialerHarness(t, dialer, forwardSpec{host: "localhost", port: 22}, 8)
	first := tunnelDialLocal(t, h.addr)
	tunnelEchoRoundTrip(t, first, "otp-first")
	first.Close()
	time.Sleep(40 * time.Millisecond)
	second := tunnelDialLocal(t, h.addr)
	second.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	if n, err := second.Read(b[:]); err == nil || n != 0 {
		t.Fatalf("second legacy connection remained open: n=%d err=%v", n, err)
	}
	second.Close()
	waitTunnelString(t, h.logs, "peer 2FA required")
	deadline := time.Now().Add(time.Second)
	for logins.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("second legacy login did not occur")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := auths.Load(); got != 1 {
		t.Fatalf("OTP submissions = %d, want 1 consumed by first attempt", got)
	}
	if readFileString(t, configPath) == "" {
		t.Fatal("config missing")
	}
	_ = h.stop(t)
}

func TestTunnelTrustedDevicePolicyAndDirectIPRejectedBeforeDial(t *testing.T) {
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
	out, err := runCLI(t, "tunnel", "123456789", "-L", "0:localhost:22", "--trust-device", "--otp", "012345", "--policy", policy)
	if err == nil || !isPolicyError(err) || !strings.Contains(err.Error(), "config_write") {
		t.Fatalf("tunnel trust policy denial = %v out=%q", err, out)
	}
	assertNoTCPConnection(t, listener, 80*time.Millisecond)

	direct := listener.Addr().String()
	saveExecTestConfig(t, &config.Config{
		Peers: map[string]config.Peer{direct: {Name: "direct", Password: "pw"}},
	})
	out, err = runCLI(t, "tunnel", direct, "-L", "0:localhost:22", "--trust-device", "--otp", "012345")
	if err == nil || !strings.Contains(err.Error(), "direct-IP") || !strings.Contains(err.Error(), "trusted-device") {
		t.Fatalf("tunnel direct-IP trust rejection = %v out=%q", err, out)
	}
	assertNoTCPConnection(t, listener, 80*time.Millisecond)
}

func TestTunnelStalledProbeDoesNotBlockNormalParallelMappingDial(t *testing.T) {
	setupExecTestEnv(t)
	reached := make(chan struct{})
	release := make(chan struct{})
	var reachedOnce sync.Once
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	peer := startTunnelMockPeerConfig(t, tunnelMockPeerConfig{
		features: &pb.Features{PortForwardMux: true},
		handle:   tunnelMuxEchoSession,
		loginGate: func(n int) <-chan struct{} {
			if n == 1 {
				reachedOnce.Do(func() { close(reached) })
				return release
			}
			return nil
		},
	})
	cmd := tunnelTestCommand(t, "--yes", "--timeout", "2s")
	dialer, err := newConfiguredTunnelDialer(cmd, peer.addr(), "pw", false)
	if err != nil {
		t.Fatal(err)
	}
	h1 := startTunnelDialerHarness(t, dialer, forwardSpec{host: "localhost", port: 22}, 8)
	h2 := startTunnelDialerHarness(t, dialer, forwardSpec{host: "localhost", port: 23}, 8)
	first := tunnelDialLocal(t, h1.addr)
	defer first.Close()
	select {
	case <-reached:
	case <-time.After(2 * time.Second):
		t.Fatal("first mapping probe did not reach stalled peer")
	}
	second := tunnelDialLocal(t, h2.addr)
	tunnelEchoRoundTrip(t, second, "parallel-mapping")
	second.Close()
	releaseOnce.Do(func() { close(release) })
	tunnelEchoRoundTrip(t, first, "after-release")
}

func TestTunnelTrustDialWaitHonorsContextCancellation(t *testing.T) {
	setupExecTestEnv(t)
	reached := make(chan struct{})
	release := make(chan struct{})
	var reachedOnce sync.Once
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	mock := newTrustedCLIMock(t, "123456789", func(m *trustedCLIMock, sc *hbb.SecureConn, login *pb.LoginRequest) error {
		reachedOnce.Do(func() { close(reached) })
		<-release
		return statusWritePeerMsg(sc, tunnelTrustedPeerSuccess(nil, nil))
	})
	saveExecTestConfig(t, mock.config("pw"))
	cmd := tunnelTestCommand(t, "--trust-device", "--otp", "012345", "--relay", "--timeout", "2s")
	dialer, err := newConfiguredTunnelDialer(cmd, "123456789", "pw", true)
	if err != nil {
		t.Fatal(err)
	}
	firstDone := make(chan error, 1)
	go func() {
		result, err := dialer.DialForward(context.Background(), "localhost", 22, true)
		if result != nil {
			if result.Mux != nil {
				_ = result.Mux.Close()
				_ = result.Mux.Wait()
			}
			if result.Legacy != nil {
				_ = result.Legacy.Close()
			}
		}
		firstDone <- err
	}()
	select {
	case <-reached:
	case <-time.After(2 * time.Second):
		t.Fatal("first trusted-device dial did not reach peer")
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	result, err := dialer.DialForward(waitCtx, "localhost", 22, true)
	if result != nil {
		t.Fatal("canceled waiting dial returned a tunnel")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting DialForward error = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("canceled waiting dial took %v", elapsed)
	}
	if logins := mock.loginRequests(); len(logins) != 1 {
		t.Fatalf("logins = %d, want 1 while serialized enrollment is stalled", len(logins))
	}
	releaseOnce.Do(func() { close(release) })
	select {
	case err := <-firstDone:
		if err != nil {
			t.Fatalf("first trusted-device dial failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first trusted-device dial did not finish after release")
	}
}
