package hbb

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func TestQueryOnlineOverallTimeout(t *testing.T) {
	for _, tc := range []struct {
		name        string
		filterPort1 bool
	}{
		{"filtered port-1", true},
		{"refused port-1 with silent fallback", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var udpConn net.PacketConn
			var tcpLn net.Listener
			var port int
			for attempt := 0; attempt < 50; attempt++ {
				pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				p := pc.LocalAddr().(*net.UDPAddr).Port
				if p <= 1 {
					pc.Close()
					continue
				}
				ln, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)))
				if err != nil {
					pc.Close()
					continue
				}
				udpConn, tcpLn, port = pc, ln, p
				break
			}
			if udpConn == nil {
				t.Fatal("could not bind adjacent silent UDP/TCP ports")
			}

			var wg sync.WaitGroup
			var mu sync.Mutex
			var conns []net.Conn
			cleanup := func() {
				udpConn.Close()
				tcpLn.Close()
				mu.Lock()
				for _, conn := range conns {
					conn.Close()
				}
				mu.Unlock()
				wg.Wait()
			}
			defer cleanup()

			wg.Add(1)
			go func() {
				defer wg.Done()
				buf := make([]byte, 4096)
				for {
					if _, _, err := udpConn.ReadFrom(buf); err != nil {
						return
					}
				}
			}()
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					conn, err := tcpLn.Accept()
					if err != nil {
						return
					}
					mu.Lock()
					conns = append(conns, conn)
					mu.Unlock()
					wg.Add(1)
					go func(conn net.Conn) {
						defer wg.Done()
						defer conn.Close()
						buf := make([]byte, 4096)
						for {
							if _, err := conn.Read(buf); err != nil {
								return
							}
						}
					}(conn)
				}
			}()

			port1Addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port-1))
			dial := func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
				if addr == port1Addr {
					if tc.filterPort1 {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					return nil, errors.New("connection refused")
				}
				return defaultOnlineTCPDial(ctx, addr, timeout)
			}

			timeout := 400 * time.Millisecond
			start := time.Now()
			_, _, err := queryOnlineWithDial(fmt.Sprintf("127.0.0.1:%d", port), []string{"peer"}, timeout, dial)
			elapsed := time.Since(start)
			if err == nil {
				t.Fatal("QueryOnline succeeded against silent servers")
			}
			if elapsed < timeout-100*time.Millisecond {
				t.Fatalf("QueryOnline returned after %v, before timeout %v", elapsed, timeout)
			}
			if elapsed > 700*time.Millisecond {
				t.Fatalf("QueryOnline wall time %v, want near timeout %v (not a multiple)", elapsed, timeout)
			}
		})
	}
}

type blockingTestConn struct {
	closed chan struct{}
	once   sync.Once
}

func (c *blockingTestConn) Read([]byte) (int, error) {
	<-c.closed
	return 0, net.ErrClosed
}
func (c *blockingTestConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *blockingTestConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}
func (c *blockingTestConn) LocalAddr() net.Addr              { return nil }
func (c *blockingTestConn) RemoteAddr() net.Addr             { return nil }
func (c *blockingTestConn) SetDeadline(time.Time) error      { return nil }
func (c *blockingTestConn) SetReadDeadline(time.Time) error  { return nil }
func (c *blockingTestConn) SetWriteDeadline(time.Time) error { return nil }

func TestQueryOnlineZeroTimeoutCancelsLosingTCPProbe(t *testing.T) {
	udpLn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpLn.Close()

	tcpDialed := make(chan struct{})
	var dialOnce sync.Once
	dialedConns := make(chan *blockingTestConn, 4)
	dial := func(context.Context, string, time.Duration) (net.Conn, error) {
		c := &blockingTestConn{closed: make(chan struct{})}
		dialedConns <- c
		dialOnce.Do(func() { close(tcpDialed) })
		return c, nil
	}
	udpDone := make(chan struct{})
	go func() {
		defer close(udpDone)
		buf := make([]byte, 4096)
		n, addr, err := udpLn.ReadFrom(buf)
		if err != nil {
			return
		}
		msg := &pb.RendezvousMessage{}
		if err := decodeRendezvousMessage(buf[:n], msg); err != nil || msg.GetOnlineRequest() == nil {
			return
		}
		select {
		case <-tcpDialed:
		case <-time.After(time.Second):
			return
		}
		data, err := proto.Marshal(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_OnlineResponse{
			OnlineResponse: &pb.OnlineResponse{States: []byte{0x80}},
		}})
		if err != nil {
			return
		}
		_, _ = udpLn.WriteTo(data, addr)
	}()

	result, _, err := queryOnlineWithDial(udpLn.LocalAddr().String(), []string{"peer"}, 0, dial)
	if err != nil {
		t.Fatalf("QueryOnline failed: %v", err)
	}
	if !result["peer"] {
		t.Fatal("expected peer online")
	}
	<-udpDone

	var conn *blockingTestConn
	select {
	case conn = <-dialedConns:
	case <-time.After(time.Second):
		t.Fatal("TCP probe was not dialed")
	}
	select {
	case <-conn.closed:
	case <-time.After(time.Second):
		t.Fatal("losing zero-timeout TCP probe was not closed")
	}
	select {
	case extra := <-dialedConns:
		t.Fatalf("unexpected second TCP dial after cancellation: %p", extra)
	case <-time.After(100 * time.Millisecond):
	}
}
