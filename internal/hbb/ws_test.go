package hbb

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

type wsTestServer struct {
	ln net.Listener
}

func startWSServer(t *testing.T, handler func(*wsTestConn)) *wsTestServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &wsTestServer{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				sc, err := acceptWSTestConn(conn)
				if err != nil {
					return
				}
				handler(sc)
			}(conn)
		}
	}()
	return s
}

func (s *wsTestServer) URL(path string) string {
	return "ws://" + s.ln.Addr().String() + path
}

type wsTestConn struct {
	conn net.Conn
	br   *bufio.Reader
}

func acceptWSTestConn(conn net.Conn) (*wsTestConn, error) {
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	line, err := readLimitedLine(br, 4096)
	if err != nil {
		return nil, err
	}
	parts := strings.Fields(line)
	if len(parts) < 3 || parts[0] != "GET" {
		return nil, errors.New("bad request line")
	}
	var key string
	for {
		h, err := readLimitedLine(br, 4096)
		if err != nil {
			return nil, err
		}
		if h == "" {
			break
		}
		if name, value, ok := strings.Cut(h, ":"); ok && strings.EqualFold(strings.TrimSpace(name), "Sec-WebSocket-Key") {
			key = strings.TrimSpace(value)
		}
	}
	if key == "" {
		return nil, errors.New("missing key")
	}
	sum := sha1.Sum([]byte(key + wsGUID))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	_, err = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+accept+"\r\n\r\n")
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return &wsTestConn{conn: conn, br: br}, nil
}

func (s *wsTestConn) writeFrame(fin bool, opcode byte, payload []byte) error {
	head := []byte{opcode}
	if fin {
		head[0] |= 0x80
	}
	switch {
	case len(payload) <= 125:
		head = append(head, byte(len(payload)))
	case len(payload) <= 0xffff:
		head = append(head, 126, byte(len(payload)>>8), byte(len(payload)))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(len(payload)))
		head = append(head, 127)
		head = append(head, ext[:]...)
	}
	if _, err := s.conn.Write(head); err != nil {
		return err
	}
	_, err := s.conn.Write(payload)
	return err
}

func (s *wsTestConn) writeMsg(msg *pb.RendezvousMessage) error {
	data, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	return s.writeFrame(true, wsOpBinary, data)
}

func (s *wsTestConn) readFrame() (bool, byte, []byte, error) {
	var head [2]byte
	if _, err := io.ReadFull(s.br, head[:]); err != nil {
		return false, 0, nil, err
	}
	fin := head[0]&0x80 != 0
	opcode := head[0] & 0x0f
	if head[1]&0x80 == 0 {
		return false, 0, nil, errors.New("client frame not masked")
	}
	length := uint64(head[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(s.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(s.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if _, err := io.ReadFull(s.br, mask[:]); err != nil {
		return false, 0, nil, err
	}
	payload := make([]byte, int(length))
	if _, err := io.ReadFull(s.br, payload); err != nil {
		return false, 0, nil, err
	}
	for i := range payload {
		payload[i] ^= mask[i&3]
	}
	return fin, opcode, payload, nil
}

func (s *wsTestConn) readRendezvous() (*pb.RendezvousMessage, error) {
	for {
		fin, opcode, payload, err := s.readFrame()
		if err != nil {
			return nil, err
		}
		if opcode == wsOpPing || opcode == wsOpPong {
			continue
		}
		if !fin {
			return nil, errors.New("unexpected fragmented client frame")
		}
		if opcode != wsOpBinary {
			return nil, fmt.Errorf("unexpected client opcode %d", opcode)
		}
		msg := &pb.RendezvousMessage{}
		if err := proto.Unmarshal(payload, msg); err != nil {
			return nil, err
		}
		return msg, nil
	}
}

func TestConnectViaWebSocketRendezvous(t *testing.T) {
	serverPub, serverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerPub, peerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerAddr, done := runMockPeer(t, peerPriv, "test-peer", "hunter2")

	gotRequest := make(chan *pb.PunchHoleRequest, 1)
	rv := startWSServer(t, func(sc *wsTestConn) {
		msg, err := sc.readRendezvous()
		if err != nil {
			return
		}
		ph := msg.GetPunchHoleRequest()
		if ph == nil {
			return
		}
		gotRequest <- ph
		resp := &pb.RendezvousMessage{
			Union: &pb.RendezvousMessage_PunchHoleResponse{
				PunchHoleResponse: &pb.PunchHoleResponse{
					SocketAddr: EncodeAddr(*peerAddr),
					Pk:         mustSignIDPk(t, serverPriv, "test-peer", peerPub),
					Union:      &pb.PunchHoleResponse_NatType{NatType: pb.NatType_ASYMMETRIC},
				},
			},
		}
		_ = sc.writeMsg(resp)
	})

	key := base64.StdEncoding.EncodeToString(serverPub)
	c, err := Connect(DialOpts{
		Server:   rv.URL("/ws/id"),
		PeerID:   "test-peer",
		Password: "hunter2",
		Key:      key,
		ConnType: pb.ConnType_TERMINAL,
		Timeout:  10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Connect via websocket failed: %v", err)
	}
	defer c.Close()
	if !c.Direct() {
		t.Fatal("connection was not direct")
	}
	if _, err := c.Login(LoginTunnel, LoginSpec{Host: "localhost", Port: 22}); err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	c.SetRaw()
	if _, err := c.WriteRaw([]byte("ping-through-ws")); err != nil {
		t.Fatalf("WriteRaw: %v", err)
	}
	buf := make([]byte, 64)
	n, err := c.ReadRaw(buf)
	if err != nil || string(buf[:n]) != "ping-through-ws" {
		t.Fatalf("echo = %q, %v", buf[:n], err)
	}
	c.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("mock peer did not finish")
	}
	select {
	case ph := <-gotRequest:
		if ph.GetId() != "test-peer" || ph.GetLicenceKey() != key || ph.GetVersion() != Version || ph.GetConnType() != pb.ConnType_TERMINAL {
			t.Fatalf("unexpected PunchHoleRequest: %+v", ph)
		}
	case <-time.After(time.Second):
		t.Fatal("rendezvous server received no PunchHoleRequest")
	}
}

func TestWebSocketRendezvousFailures(t *testing.T) {
	serverPub, serverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(serverPub)
	cases := []struct {
		name    string
		reply   *pb.PunchHoleResponse
		wantErr string
	}{
		{"offline", &pb.PunchHoleResponse{Failure: pb.PunchHoleResponse_OFFLINE}, "remote desktop is offline"},
		{"missing", &pb.PunchHoleResponse{Failure: pb.PunchHoleResponse_ID_NOT_EXIST}, "id does not exist"},
		{"key mismatch", &pb.PunchHoleResponse{Failure: pb.PunchHoleResponse_LICENSE_MISMATCH}, "key mismatch"},
		{"other", &pb.PunchHoleResponse{OtherFailure: "custom failure"}, "custom failure"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rv := startWSServer(t, func(sc *wsTestConn) {
				if _, err := sc.readRendezvous(); err != nil {
					return
				}
				_ = sc.writeMsg(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_PunchHoleResponse{PunchHoleResponse: tc.reply}})
			})
			_, err := punchContext(context.Background(), rv.URL("/ws/id"), "missing-peer", key, "", false, pb.ConnType_DEFAULT_CONN, 2*time.Second)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("punchContext err = %v, want %q", err, tc.wantErr)
			}
		})
	}

	t.Run("direct failure without relay", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		closedAddr := ln.Addr().(*net.TCPAddr).AddrPort()
		ln.Close()
		peerPub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rv := startWSServer(t, func(sc *wsTestConn) {
			if _, err := sc.readRendezvous(); err != nil {
				return
			}
			_ = sc.writeMsg(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_PunchHoleResponse{PunchHoleResponse: &pb.PunchHoleResponse{
				SocketAddr: EncodeAddr(closedAddr),
				Pk:         mustSignIDPk(t, serverPriv, "dead-peer", peerPub),
				Union:      &pb.PunchHoleResponse_NatType{NatType: pb.NatType_ASYMMETRIC},
			}}})
		})
		_, err = Connect(DialOpts{Server: rv.URL("/ws/id"), PeerID: "dead-peer", Password: "pw", Key: key, Timeout: 2 * time.Second})
		if err == nil || !strings.Contains(err.Error(), "direct-only") {
			t.Fatalf("Connect err = %v, want direct-only relay error", err)
		}
	})

	t.Run("force relay rejected", func(t *testing.T) {
		rv := startWSServer(t, func(sc *wsTestConn) {})
		_, err := punchContext(context.Background(), rv.URL("/ws/id"), "peer", key, "", true, pb.ConnType_DEFAULT_CONN, time.Second)
		if err == nil || !strings.Contains(err.Error(), "relay is not supported") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestQueryOnlineViaWebSocket(t *testing.T) {
	got := make(chan *pb.OnlineRequest, 1)
	rv := startWSServer(t, func(sc *wsTestConn) {
		msg, err := sc.readRendezvous()
		if err != nil {
			return
		}
		req := msg.GetOnlineRequest()
		if req == nil {
			return
		}
		got <- req
		// Peers a=1, b=0, c=1 -> bits 10100000 = 0xa0.
		_ = sc.writeMsg(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_OnlineResponse{OnlineResponse: &pb.OnlineResponse{States: []byte{0xa0}}}})
	})
	res, latency, err := QueryOnline(rv.URL("/ws/id"), []string{"1001", "1002", "1003"}, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !res["1001"] || res["1002"] || !res["1003"] {
		t.Fatalf("online states = %v", res)
	}
	if latency <= 0 {
		t.Fatal("latency not measured")
	}
	select {
	case req := <-got:
		if strings.Join(req.GetPeers(), ",") != "1001,1002,1003" {
			t.Fatalf("peers = %v", req.GetPeers())
		}
	case <-time.After(time.Second):
		t.Fatal("server received no online request")
	}
}

func TestWebSocketFramesAndControl(t *testing.T) {
	serverDone := make(chan error, 1)
	rv := startWSServer(t, func(sc *wsTestConn) {
		defer close(serverDone)
		// Send a fragmented binary message with a ping in the middle; read the pong.
		msg := &pb.RendezvousMessage{Union: &pb.RendezvousMessage_OnlineResponse{OnlineResponse: &pb.OnlineResponse{States: []byte{0x80}}}}
		data, _ := proto.Marshal(msg)
		split := len(data) / 2
		_ = sc.writeFrame(false, wsOpBinary, data[:split])
		_ = sc.writeFrame(true, wsOpPing, []byte("hi"))
		_, opcode, payload, err := sc.readFrame()
		if err != nil || opcode != wsOpPong || string(payload) != "hi" {
			serverDone <- fmt.Errorf("pong = %d %q %v", opcode, payload, err)
			return
		}
		_ = sc.writeFrame(true, wsOpContinuation, data[split:])
		// Then wait for close.
		_, opcode, _, _ = sc.readFrame()
		if opcode != wsOpClose {
			serverDone <- fmt.Errorf("expected close frame, got opcode %d", opcode)
			return
		}
		serverDone <- nil
	})
	ws, err := dialWS(context.Background(), rv.URL("/ws/id"), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := ws.readRendezvous()
	if err != nil {
		t.Fatalf("read fragmented rendezvous: %v", err)
	}
	if msg.GetOnlineResponse() == nil || len(msg.GetOnlineResponse().GetStates()) != 1 {
		t.Fatalf("unexpected message %+v", msg)
	}
	_ = ws.Close()
	select {
	case err := <-serverDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not finish")
	}
}

func TestWebSocketRejectsBadHandshakeAndOversized(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				for {
					line, err := readLimitedLine(br, 4096)
					if err != nil || line == "" {
						break
					}
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
			}(conn)
		}
	}()
	if _, err := dialWS(context.Background(), "ws://"+ln.Addr().String()+"/ws/id", time.Second); err == nil || !strings.Contains(err.Error(), "upgrade rejected") {
		t.Fatalf("dial error = %v, want upgrade rejected", err)
	}

	// Oversized declared frame length must fail before allocating the payload.
	rv := startWSServer(t, func(sc *wsTestConn) {
		head := []byte{0x80 | wsOpBinary, 127}
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(wsMaxMessageBytes)+1)
		head = append(head, ext[:]...)
		_, _ = sc.conn.Write(head)
		time.Sleep(200 * time.Millisecond)
	})
	ws, err := dialWS(context.Background(), rv.URL("/ws/id"), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	if _, err := ws.readMessage(); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversized read err = %v", err)
	}
}

func TestWebSocketServerNormalizationAndNAT(t *testing.T) {
	if got := normalizeRendezvous("wss://Example.COM"); got != "wss://example.com/ws/id" {
		t.Fatalf("normalizeRendezvous = %q", got)
	}
	if got := normalizeRendezvous("https://EXAMPLE.com/custom"); got != "wss://example.com/custom" {
		t.Fatalf("normalizeRendezvous https = %q", got)
	}
	if got := normalizeServerAddr("ws://127.0.0.1:9999"); got != "ws://127.0.0.1:9999/ws/id" {
		t.Fatalf("normalizeServerAddr = %q", got)
	}
	nat, err := TestNATType("wss://example.com", time.Second)
	if err != nil || nat != pb.NatType_UNKNOWN_NAT {
		t.Fatalf("TestNATType ws = %v, %v", nat, err)
	}
	scope := TrustedDeviceScope("wss://Example.com", []byte("01234567890123456789012345678901"))
	if !strings.HasPrefix(scope, "v2|wss://example.com/ws/id|") {
		t.Fatalf("scope = %q", scope)
	}
	if _, err := parseWSURL("wss://user:pass@example.com"); err == nil {
		t.Fatal("parseWSURL accepted credentials")
	}
}
