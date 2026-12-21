package hbb

import (
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

// punch is the path Connect takes; --relay skips the NAT probe, which would
// otherwise consume this listener's single accept.
func TestPunchSuccess(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer listener.Close()

	targetAddrPort := netip.MustParseAddrPort("1.2.3.4:5678")
	encodedAddr := EncodeAddr(targetAddrPort)

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		msg, err := readRendezvousMessage(conn)
		if err != nil {
			return
		}

		req := msg.GetPunchHoleRequest()
		if req == nil || req.Id != "test-peer" || req.LicenceKey != "key123" || !req.ForceRelay {
			return
		}

		resp := &pb.RendezvousMessage{
			Union: &pb.RendezvousMessage_PunchHoleResponse{
				PunchHoleResponse: &pb.PunchHoleResponse{
					SocketAddr:  encodedAddr,
					Pk:          []byte("peer-pub-key"),
					RelayServer: "relay.test:21117",
					Union: &pb.PunchHoleResponse_NatType{
						NatType: pb.NatType_ASYMMETRIC,
					},
				},
			},
		}
		_ = writeRendezvousMessage(conn, resp)
	}()

	res, err := punch(listener.Addr().String(), "test-peer", "key123", "", true, pb.ConnType_DEFAULT_CONN, 2*time.Second)
	if err != nil {
		t.Fatalf("punch failed: %v", err)
	}
	peerAddr, pk, relay, natType := res.peerAddr, res.signedIDPk, res.relayServer, res.natType
	if peerAddr != targetAddrPort {
		t.Fatalf("peerAddr got %v, want %v", peerAddr, targetAddrPort)
	}
	if string(pk) != "peer-pub-key" {
		t.Fatalf("pk got %s, want peer-pub-key", pk)
	}
	if relay != "relay.test:21117" {
		t.Fatalf("relay got %s, want relay.test:21117", relay)
	}
	if natType != pb.NatType_ASYMMETRIC {
		t.Fatalf("natType got %v, want ASYMMETRIC", natType)
	}
}

func TestCheckOnline(t *testing.T) {
	// hbbs layout: OnlineRequest is served on the TCP listener at port-1
	// relative to the rendezvous port (21115 vs 21116).
	var listener net.Listener
	var serverPort int
	for attempt := 0; attempt < 20; attempt++ {
		base, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := base.Addr().(*net.TCPAddr).Port
		if port <= 1 {
			base.Close()
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port-1))
		base.Close()
		if err != nil {
			continue
		}
		listener, serverPort = ln, port
		break
	}
	if listener == nil {
		t.Fatal("could not bind adjacent online-status ports")
	}
	defer listener.Close()
	serverAddr := fmt.Sprintf("127.0.0.1:%d", serverPort)

	go func() {
		for i := 0; i < 2; i++ {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			msg, err := readRendezvousMessage(conn)
			if err != nil {
				conn.Close()
				return
			}
			olReq := msg.GetOnlineRequest()
			if olReq == nil || len(olReq.Peers) == 0 {
				conn.Close()
				return
			}

			states := []byte{0}
			if olReq.Peers[0] == "online-peer" {
				states = []byte{0x80}
			}

			resp := &pb.RendezvousMessage{
				Union: &pb.RendezvousMessage_OnlineResponse{
					OnlineResponse: &pb.OnlineResponse{
						States: states,
					},
				},
			}
			_ = writeRendezvousMessage(conn, resp)
			conn.Close()
		}
	}()

	online, err := CheckOnline(serverAddr, "online-peer", 2*time.Second)
	if err != nil {
		t.Fatalf("CheckOnline online-peer failed: %v", err)
	}
	if !online {
		t.Fatalf("expected online true, got false")
	}

	offline, err := CheckOnline(serverAddr, "offline-peer", 2*time.Second)
	if err != nil {
		t.Fatalf("CheckOnline offline-peer failed: %v", err)
	}
	if offline {
		t.Fatalf("expected online false, got true")
	}
}

func TestCheckOnlineDoesNotWaitForSilentUDP(t *testing.T) {
	var tcpLn net.Listener
	var udpLn net.PacketConn
	var serverPort int
	for attempt := 0; attempt < 20; attempt++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		if port == 65535 {
			ln.Close()
			continue
		}
		packet, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port+1))
		if err != nil {
			ln.Close()
			continue
		}
		tcpLn, udpLn, serverPort = ln, packet, port+1
		break
	}
	if tcpLn == nil {
		t.Fatal("could not bind adjacent tcp/udp ports")
	}
	defer tcpLn.Close()
	defer udpLn.Close()

	go func() {
		buf := make([]byte, 4096)
		for {
			if _, _, err := udpLn.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	go func() {
		conn, err := tcpLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		msg, err := readRendezvousMessage(conn)
		if err != nil {
			return
		}
		if msg.GetOnlineRequest() == nil {
			return
		}
		_ = writeRendezvousMessage(conn, &pb.RendezvousMessage{
			Union: &pb.RendezvousMessage_OnlineResponse{
				OnlineResponse: &pb.OnlineResponse{States: []byte{0x80}},
			},
		})
	}()

	start := time.Now()
	online, err := CheckOnline(fmt.Sprintf("127.0.0.1:%d", serverPort), "race-peer", 2*time.Second)
	if err != nil {
		t.Fatalf("CheckOnline failed: %v", err)
	}
	if !online {
		t.Fatal("expected online true")
	}
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("CheckOnline waited %v for silent UDP before TCP fallback", elapsed)
	}
}

func TestCheckOnlineUDP(t *testing.T) {
	// Legacy hbbs answered OnlineRequest over UDP on the rendezvous port.
	udpLn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp listen failed: %v", err)
	}
	defer udpLn.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		n, addr, err := udpLn.ReadFrom(buf)
		if err != nil {
			return
		}
		msg := &pb.RendezvousMessage{}
		if err := proto.Unmarshal(buf[:n], msg); err != nil {
			return
		}
		olReq := msg.GetOnlineRequest()
		if olReq == nil || len(olReq.Peers) != 1 || olReq.Peers[0] != "udp-peer" {
			return
		}
		resp := &pb.RendezvousMessage{
			Union: &pb.RendezvousMessage_OnlineResponse{
				OnlineResponse: &pb.OnlineResponse{States: []byte{0x80}},
			},
		}
		data, _ := proto.Marshal(resp)
		_, _ = udpLn.WriteTo(data, addr)
	}()

	online, err := CheckOnline(udpLn.LocalAddr().String(), "udp-peer", 2*time.Second)
	if err != nil {
		t.Fatalf("CheckOnline udp failed: %v", err)
	}
	if !online {
		t.Fatalf("expected udp online true, got false")
	}
	<-done
}
