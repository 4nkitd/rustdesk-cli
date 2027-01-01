package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/4nkitd/rustdesk-cli/internal/hbb"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func TestTunnelMuxCreditBlockedStalledPeerShutdown(t *testing.T) {
	blocked := make(chan struct{})
	var blockedOnce sync.Once
	peer := startTunnelMockPeer(t, &pb.Features{PortForwardMux: true}, func(s *tunnelMockSession) error {
		stop := make(chan struct{})
		var tickerWG sync.WaitGroup
		defer func() {
			close(stop)
			tickerWG.Wait()
		}()
		tickerWG.Add(1)
		go func() {
			defer tickerWG.Done()
			ticker := time.NewTicker(20 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-stop:
					return
				case now := <-ticker.C:
					_ = s.sendMessage(&pb.Message{Union: &pb.Message_TestDelay{TestDelay: &pb.TestDelay{
						Time: now.UnixNano(), FromClient: false,
					}}})
				}
			}
		}()
		received := 0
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
				_ = s.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Opened{
					Opened: &pb.PortForwardOpened{
						ChannelId: u.Open.GetChannelId(), Success: true, Window: hbb.MuxChannelWindow,
					},
				}})
			case *pb.PortForwardChannel_Data:
				received += len(u.Data.GetData())
				if received >= hbb.MuxMaxSendCredit {
					blockedOnce.Do(func() { close(blocked) })
				}
			}
		}
	})
	h := startTunnelMappingHarness(t, hbb.DialOpts{
		PeerID: peer.addr(), Yes: true, Timeout: 2 * time.Second,
	}, forwardSpec{host: "localhost", port: 22}, 8)
	conn := tunnelDialLocal(t, h.addr)
	defer conn.Close()
	writeDone := make(chan error, 1)
	go func() {
		_, err := conn.Write(bytes.Repeat([]byte{7}, 2*hbb.MuxMaxSendCredit))
		writeDone <- err
	}()
	select {
	case <-blocked:
	case <-time.After(3 * time.Second):
		t.Fatal("peer never observed a credit-blocked channel")
	}
	start := time.Now()
	err := h.stop(t)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("serve returned %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("shutdown took %v with credit-blocked stalled peer", elapsed)
	}
	select {
	case <-writeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("local writer did not unblock on shutdown")
	}
	conn.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if n, err := conn.Read(b[:]); err == nil || n != 0 {
		t.Fatalf("local connection remained open after shutdown: n=%d err=%v", n, err)
	}
}

func TestTunnelChildAcceptErrorAbortsDial(t *testing.T) {
	for _, tc := range []struct {
		name   string
		legacy bool
	}{
		{"in-flight probe", false},
		{"in-flight legacy dial", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stall := tunnelTestListener(t)
			t.Cleanup(func() { stall.Close() })
			accepted := make(chan struct{})
			peerDone := make(chan struct{})
			go func() {
				defer close(peerDone)
				conn, err := stall.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				sc := hbb.NewSecureConn(conn)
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

			trigger := tunnelTestListener(t)
			serviceLn := tunnelTestListener(t)
			t.Cleanup(func() {
				trigger.Close()
				serviceLn.Close()
			})
			mapping := &tunnelMapping{
				opts: hbb.DialOpts{PeerID: stall.Addr().String(), Yes: true, Timeout: 5 * time.Second},
				spec: forwardSpec{host: "localhost", port: 22},
			}
			mapping.legacy = tc.legacy
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			services := []tunnelListener{
				{
					listener: trigger,
					handle: func(ctx context.Context, _ net.Conn) error {
						<-ctx.Done()
						return ctx.Err()
					},
				},
				{listener: serviceLn, handle: mapping.handle},
			}
			finished := make(chan error, 1)
			go func() {
				finished <- serveTunnelListeners(ctx, services, 4, io.Discard)
			}()

			local := tunnelDialLocal(t, serviceLn.Addr().String())
			defer local.Close()
			select {
			case <-accepted:
			case <-time.After(2 * time.Second):
				t.Fatal("dial never reached stalling peer")
			}
			if err := trigger.Close(); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			select {
			case err := <-finished:
				if err == nil || !strings.Contains(err.Error(), "accept") {
					t.Fatalf("serve error = %v, want accept error", err)
				}
				if elapsed := time.Since(start); elapsed > 2*time.Second {
					t.Fatalf("accept error shutdown took %v", elapsed)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("accept error did not abort in-flight dial")
			}
			select {
			case <-peerDone:
			case <-time.After(2 * time.Second):
				t.Fatal("stalled peer connection was not closed")
			}
		})
	}
}

func TestTunnelChildAcceptErrorClosesMux(t *testing.T) {
	peer := startTunnelMockPeer(t, &pb.Features{PortForwardMux: true}, tunnelMuxEchoSession)
	trigger := tunnelTestListener(t)
	serviceLn := tunnelTestListener(t)
	t.Cleanup(func() {
		trigger.Close()
		serviceLn.Close()
	})
	mapping := &tunnelMapping{
		opts: hbb.DialOpts{PeerID: peer.addr(), Yes: true, Timeout: 2 * time.Second},
		spec: forwardSpec{host: "localhost", port: 22},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	services := []tunnelListener{
		{
			listener: trigger,
			handle: func(ctx context.Context, _ net.Conn) error {
				<-ctx.Done()
				return ctx.Err()
			},
		},
		{listener: serviceLn, handle: mapping.handle},
	}
	finished := make(chan error, 1)
	go func() {
		finished <- serveTunnelListeners(ctx, services, 4, io.Discard)
		defer closeTunnelMappings([]*tunnelMapping{mapping})
	}()
	local := tunnelDialLocal(t, serviceLn.Addr().String())
	defer local.Close()
	tunnelEchoRoundTrip(t, local, "mux-active")
	if err := trigger.Close(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	select {
	case err := <-finished:
		if err == nil || !strings.Contains(err.Error(), "accept") {
			t.Fatalf("serve error = %v, want accept error", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("accept error shutdown took %v", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("accept error did not shut down mux listener")
	}
	deadline := time.Now().Add(time.Second)
	for {
		mapping.mu.Lock()
		mux := mapping.mux
		mapping.mu.Unlock()
		if mux == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("mapping retained mux after accept error cancellation")
		}
		time.Sleep(10 * time.Millisecond)
	}
	local.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if n, err := local.Read(b[:]); err == nil || n != 0 {
		t.Fatalf("local connection remained open after child cancel: n=%d err=%v", n, err)
	}
}

func TestTunnelProbeLoginErrorRetriesAndSanitized(t *testing.T) {
	for _, tc := range []struct {
		name       string
		loginError string
		want       string
		forbid     []string
	}{
		{
			name:       "permission",
			loginError: "No permission of IP tunneling",
			want:       "No permission of IP tunneling",
		},
		{
			name:       "unreachable",
			loginError: "Failed to access remote host 127.0.0.1:22\x1b[31m pw " + strings.Repeat("z", 700),
			want:       "Failed to access remote host 127.0.0.1:22",
			forbid:     []string{"\x1b", "pw"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := startTunnelMockPeerConfig(t, tunnelMockPeerConfig{
				features: &pb.Features{PortForwardMux: true},
				handle:   tunnelMuxEchoSession,
				loginError: func(n int) string {
					if n == 1 {
						return tc.loginError
					}
					return ""
				},
			})
			h := startTunnelMappingHarness(t, hbb.DialOpts{
				PeerID: peer.addr(), Password: "pw", Yes: true, Timeout: 2 * time.Second,
			}, forwardSpec{host: "localhost", port: 22}, 8)
			first := tunnelDialLocal(t, h.addr)
			var b [1]byte
			if n, err := first.Read(b[:]); err == nil || n != 0 {
				t.Fatalf("failed probe left local connection open: n=%d err=%v", n, err)
			}
			first.Close()
			waitTunnelString(t, h.logs, tc.want)
			logs := h.logs.String()
			for _, bad := range tc.forbid {
				if strings.Contains(logs, bad) {
					t.Fatalf("probe error log contains %q: %q", bad, logs)
				}
			}
			h.mapping.mu.Lock()
			legacy, mux, probe := h.mapping.legacy, h.mapping.mux, h.mapping.probe
			h.mapping.mu.Unlock()
			if legacy || mux != nil || probe != nil {
				t.Fatalf("probe error latched state: legacy=%v mux=%v probe=%v", legacy, mux, probe)
			}
			second := tunnelDialLocal(t, h.addr)
			tunnelEchoRoundTrip(t, second, "retry-ok")
			second.Close()
			logins := peer.loginRequests()
			if len(logins) != 2 {
				t.Fatalf("logins = %d, want 2 (probe error then retry)", len(logins))
			}
			for i, login := range logins {
				pf := login.GetPortForward()
				if pf == nil || !pf.GetMultiplex() {
					t.Fatalf("login %d multiplex = %+v, want true", i, pf)
				}
			}
			_ = h.stop(t)
		})
	}
}

func TestTunnelLocalSocketClosedDuringProbeKeepsMux(t *testing.T) {
	reached := make(chan struct{})
	release := make(chan struct{})
	var reachedOnce sync.Once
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
	h := startTunnelMappingHarness(t, hbb.DialOpts{
		PeerID: peer.addr(), Yes: true, Timeout: 2 * time.Second,
	}, forwardSpec{host: "localhost", port: 22}, 8)
	first := tunnelDialLocal(t, h.addr)
	select {
	case <-reached:
	case <-time.After(2 * time.Second):
		t.Fatal("probe never reached peer")
	}
	first.Close()
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for {
		h.mapping.mu.Lock()
		mux := h.mapping.mux
		h.mapping.mu.Unlock()
		if mux != nil {
			select {
			case <-mux.Done():
				t.Fatalf("mux died after local socket closed during probe: %v", mux.Err())
			default:
				break
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("mapping did not adopt mux after probe completed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	second := tunnelDialLocal(t, h.addr)
	tunnelEchoRoundTrip(t, second, "mux-alive")
	second.Close()
	if logins := peer.loginRequests(); len(logins) != 1 {
		t.Fatalf("logins = %d, want 1 shared mux", len(logins))
	}
	_ = h.stop(t)
}
