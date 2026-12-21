package hbb

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func startNatRendezvousFixture(t *testing.T, probePorts [2]int32, natDelay time.Duration) (string, <-chan *pb.PunchHoleRequest, <-chan time.Time) {
	t.Helper()
	var listeners [2]net.Listener
	var err error
	for attempt := 0; attempt < 100; attempt++ {
		listeners[0], err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := listeners[0].Addr().(*net.TCPAddr).Port
		listeners[1], err = net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port-1))
		if err == nil {
			break
		}
		listeners[0].Close()
	}
	if err != nil {
		t.Fatalf("reserve adjacent NAT listeners: %v", err)
	}

	punchCh := make(chan *pb.PunchHoleRequest, 4)
	requestCh := make(chan time.Time, 4)
	stopCh := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	var conns []net.Conn

	stop := func() {
		close(stopCh)
		for _, ln := range listeners {
			ln.Close()
		}
		mu.Lock()
		for _, conn := range conns {
			conn.Close()
		}
		mu.Unlock()
		wg.Wait()
	}
	t.Cleanup(stop)

	handle := func(conn net.Conn, probePort int32) {
		defer wg.Done()
		defer conn.Close()
		mu.Lock()
		conns = append(conns, conn)
		mu.Unlock()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		msg, err := readRendezvousMessage(conn)
		if err != nil {
			return
		}
		if msg.GetTestNatRequest() != nil {
			if natDelay > 0 {
				timer := time.NewTimer(natDelay)
				select {
				case <-timer.C:
				case <-stopCh:
					timer.Stop()
					return
				}
			}
			_ = writeRendezvousMessage(conn, &pb.RendezvousMessage{
				Union: &pb.RendezvousMessage_TestNatResponse{
					TestNatResponse: &pb.TestNatResponse{Port: probePort},
				},
			})
			var b [1]byte
			_, _ = conn.Read(b[:])
			return
		}
		ph := msg.GetPunchHoleRequest()
		if ph == nil {
			return
		}
		requestCh <- time.Now()
		punchCh <- ph
		_ = writeRendezvousMessage(conn, &pb.RendezvousMessage{
			Union: &pb.RendezvousMessage_PunchHoleResponse{
				PunchHoleResponse: &pb.PunchHoleResponse{
					SocketAddr:  EncodeAddr(netip.MustParseAddrPort("127.0.0.1:9")),
					Pk:          []byte("peer-pk"),
					RelayServer: "relay.test:21117",
					Union:       &pb.PunchHoleResponse_NatType{NatType: ph.GetNatType()},
				},
			},
		})
		var b [1]byte
		_, _ = conn.Read(b[:])
	}

	for i, ln := range listeners {
		i, ln := i, ln
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				wg.Add(1)
				go handle(conn, probePorts[i])
			}
		}()
	}
	return listeners[0].Addr().String(), punchCh, requestCh
}

func TestPunchPreservesNATClassification(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ports [2]int32
		want  pb.NatType
	}{
		{"asymmetric", [2]int32{12345, 12345}, pb.NatType_ASYMMETRIC},
		{"symmetric", [2]int32{12345, 23456}, pb.NatType_SYMMETRIC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, punchCh, _ := startNatRendezvousFixture(t, tc.ports, 10*time.Millisecond)
			res, err := punchContext(context.Background(), addr, "peer", "key", "", false, pb.ConnType_DEFAULT_CONN, 2*time.Second)
			if err != nil {
				t.Fatalf("punch failed: %v", err)
			}
			if !res.peerAddr.IsValid() {
				t.Fatal("punch returned no peer address")
			}
			select {
			case req := <-punchCh:
				if req.GetNatType() != tc.want {
					t.Fatalf("PunchHoleRequest NatType = %v, want %v", req.GetNatType(), tc.want)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("rendezvous never received PunchHoleRequest")
			}
		})
	}
}

func TestPunchDoesNotWaitForSlowNATProbe(t *testing.T) {
	addr, punchCh, requestCh := startNatRendezvousFixture(t, [2]int32{12345, 12345}, 500*time.Millisecond)
	start := time.Now()
	res, err := punchContext(context.Background(), addr, "peer", "key", "", false, pb.ConnType_DEFAULT_CONN, 2*time.Second)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("punch failed: %v", err)
	}
	if !res.peerAddr.IsValid() {
		t.Fatal("punch returned no peer address")
	}
	select {
	case reqAt := <-requestCh:
		if wait := reqAt.Sub(start); wait > 300*time.Millisecond {
			t.Fatalf("PunchHoleRequest arrived after %v; rendezvous was blocked behind NAT probe", wait)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("rendezvous never received PunchHoleRequest")
	}
	select {
	case req := <-punchCh:
		if req.GetNatType() != pb.NatType_UNKNOWN_NAT {
			t.Fatalf("PunchHoleRequest NatType = %v, want UNKNOWN_NAT for slow probe", req.GetNatType())
		}
	default:
		t.Fatal("PunchHoleRequest missing")
	}
	if elapsed > 350*time.Millisecond {
		t.Fatalf("punch waited %v for a 500ms NAT probe", elapsed)
	}
}
