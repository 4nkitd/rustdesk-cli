package hbb

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func TestRecvWindowGrantRaisesBeyondConfiguredWindow(t *testing.T) {
	r := NewRecvWindow(MuxInitialWindow)
	if r.Remaining() != MuxInitialWindow {
		t.Fatalf("initial remaining = %d, want %d", r.Remaining(), MuxInitialWindow)
	}
	r.Grant(MuxChannelWindow - MuxInitialWindow)
	if r.Remaining() != MuxChannelWindow {
		t.Fatalf("remaining after Grant(192KiB) = %d, want %d", r.Remaining(), MuxChannelWindow)
	}
}

func TestMuxEmptyCloseReasonIsFatal(t *testing.T) {
	tc := newMuxTestClient(t)
	ch := tc.openChannel("localhost", 22)
	if err := tc.sendMessage(&pb.Message{Union: &pb.Message_Misc{Misc: &pb.Misc{
		Union: &pb.Misc_CloseReason{CloseReason: ""},
	}}}); err != nil {
		t.Fatal(err)
	}
	err := tc.mux.Wait()
	if err == nil {
		t.Fatal("empty CloseReason did not fail tunnel")
	}
	if !strings.Contains(err.Error(), "closed by peer") {
		t.Fatalf("empty CloseReason error = %v", err)
	}
	if _, werr := ch.Write([]byte("x")); werr == nil {
		t.Fatal("channel Write after empty CloseReason succeeded")
	} else {
		var closed *MuxClosedError
		if !errors.As(werr, &closed) {
			t.Fatalf("channel error = %T %v, want MuxClosedError", werr, werr)
		}
	}
}

func TestMuxWrongDirectionOpenAndUnknownChannelFramesIgnored(t *testing.T) {
	tc := newMuxTestClient(t)
	for _, channel := range []*pb.PortForwardChannel{
		{Union: &pb.PortForwardChannel_Open{Open: &pb.PortForwardOpen{
			ChannelId: 41, Host: "wrong.internal", Port: 22, Window: MuxChannelWindow,
		}}},
		{Union: &pb.PortForwardChannel_Data{Data: &pb.PortForwardData{ChannelId: 42, Data: []byte("unknown")}}},
		{Union: &pb.PortForwardChannel_Opened{Opened: &pb.PortForwardOpened{ChannelId: 43, Success: false, Message: "unknown"}}},
		{Union: &pb.PortForwardChannel_Close{Close: &pb.PortForwardClose{ChannelId: 44}}},
		{Union: &pb.PortForwardChannel_WindowUpdate{WindowUpdate: &pb.PortForwardWindowUpdate{ChannelId: 45, Add: MuxInitialWindow}}},
	} {
		if err := tc.sendChannel(channel); err != nil {
			t.Fatal(err)
		}
	}
	sent := &pb.TestDelay{Time: 99, FromClient: false}
	if err := tc.sendMessage(&pb.Message{Union: &pb.Message_TestDelay{TestDelay: sent}}); err != nil {
		t.Fatal(err)
	}
	echo := tc.expectMessage(2 * time.Second).GetTestDelay()
	if echo == nil || !proto.Equal(sent, echo) {
		t.Fatalf("tunnel did not survive ignored frames: %+v", echo)
	}
	tc.expectNoChannelFrame(80 * time.Millisecond)
	select {
	case <-tc.mux.Done():
		t.Fatal("ignored frames ended tunnel")
	default:
	}
}

func TestMuxDuplicateOpenedFailureAfterSuccessRefusesChannel(t *testing.T) {
	tc := newMuxTestClient(t)
	ch := tc.openChannel("localhost", 22)
	if tc.expectChannel().GetOpen() == nil {
		t.Fatal("expected Open")
	}
	if err := tc.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Opened{
		Opened: &pb.PortForwardOpened{ChannelId: ch.ID(), Success: true, Window: MuxChannelWindow},
	}}); err != nil {
		t.Fatal(err)
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := ch.WaitOpened(waitCtx); err != nil {
		t.Fatalf("WaitOpened: %v", err)
	}
	if err := tc.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Opened{
		Opened: &pb.PortForwardOpened{ChannelId: ch.ID(), Success: false, Message: "No permission of IP tunneling"},
	}}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for !ch.isTerminated() {
		if time.Now().After(deadline) {
			t.Fatal("failure Opened after success did not terminate channel")
		}
		time.Sleep(time.Millisecond)
	}
	var refusal *MuxOpenError
	if _, err := ch.Write([]byte("after")); !errors.As(err, &refusal) || !strings.Contains(err.Error(), "No permission of IP tunneling") {
		t.Fatalf("Write error = %T %v, want refusal", err, err)
	}
	tc.expectNoChannelFrame(80 * time.Millisecond)
	select {
	case <-tc.mux.Done():
		t.Fatal("channel refusal ended tunnel")
	default:
	}
	other := tc.openChannel("localhost", 23)
	if tc.expectChannel().GetOpen().GetChannelId() != other.ID() {
		t.Fatal("missing Open for channel after refusal")
	}
	if err := tc.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Opened{
		Opened: &pb.PortForwardOpened{ChannelId: other.ID(), Success: true, Window: MuxChannelWindow},
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Write([]byte("still-up")); err != nil {
		t.Fatalf("other channel Write: %v", err)
	}
	frame := tc.expectChannel()
	if data := frame.GetData(); data == nil || data.GetChannelId() != other.ID() || string(data.GetData()) != "still-up" {
		t.Fatalf("expected other channel Data, got %T", frame.GetUnion())
	}
}

type muxExternalCloseLocal struct {
	started   chan struct{}
	release   chan struct{}
	startOnce sync.Once
}

func (l *muxExternalCloseLocal) Read(p []byte) (int, error) {
	l.startOnce.Do(func() { close(l.started) })
	<-l.release
	return copy(p, "late"), nil
}

func (l *muxExternalCloseLocal) Write(p []byte) (int, error) { return len(p), nil }
func (l *muxExternalCloseLocal) Close() error                { return nil }

func TestMuxPipeLateLocalDataRacingExternalClose(t *testing.T) {
	tc := newMuxTestClient(t)
	ch, _ := tc.openWithPeer("localhost", 22)
	waitCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := ch.WaitOpened(waitCtx); err != nil {
		t.Fatal(err)
	}
	local := &muxExternalCloseLocal{started: make(chan struct{}), release: make(chan struct{})}
	pipeDone := make(chan error, 1)
	go func() { pipeDone <- ch.Pipe(local) }()
	select {
	case <-local.started:
	case <-time.After(time.Second):
		t.Fatal("local Read did not start")
	}
	if err := ch.Close(); err != nil {
		t.Fatal(err)
	}
	close(local.release)
	select {
	case err := <-pipeDone:
		if err != nil {
			t.Fatalf("Pipe returned spurious error after external Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Pipe did not finish after external Close")
	}
}

func TestMuxReadDeadlineResetByFrames(t *testing.T) {
	oldRead, oldKeep := muxReadTimeout, muxKeepaliveInterval
	muxReadTimeout = 90 * time.Millisecond
	muxKeepaliveInterval = time.Hour
	defer func() {
		muxReadTimeout = oldRead
		muxKeepaliveInterval = oldKeep
	}()
	tc := newMuxTestClient(t)
	for i := 0; i < 5; i++ {
		td := &pb.TestDelay{Time: int64(i + 1), FromClient: false}
		if err := tc.sendMessage(&pb.Message{Union: &pb.Message_TestDelay{TestDelay: td}}); err != nil {
			t.Fatal(err)
		}
		if err := tc.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_WindowUpdate{
			WindowUpdate: &pb.PortForwardWindowUpdate{ChannelId: 999, Add: 1},
		}}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(35 * time.Millisecond)
	}
	select {
	case <-tc.mux.Done():
		t.Fatalf("tunnel died despite frames resetting read deadline: %v", tc.mux.Err())
	default:
	}
}

func TestMuxOneByteReadsDrainPerFrameBoundary(t *testing.T) {
	tc := newMuxTestClient(t)
	ch, _ := tc.openWithPeer("localhost", 22)
	waitCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := ch.WaitOpened(waitCtx); err != nil {
		t.Fatal(err)
	}
	const frameSize = 4096
	const frames = 4
	for i := 0; i < frames; i++ {
		if err := tc.sendData(ch.ID(), bytes.Repeat([]byte{byte(i + 1)}, frameSize)); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 1)
	read := 0
	for read < frames*frameSize {
		n, err := ch.Read(buf)
		if err != nil || n != 1 {
			t.Fatalf("Read(%d) = %d, %v", read, n, err)
		}
		read++
		if read%frameSize == frameSize/2 {
			if msg, err := tc.nextMessage(30 * time.Millisecond); err == nil {
				t.Fatalf("premature WindowUpdate %T after %d bytes", msg.GetUnion(), read)
			}
		}
	}
	if msg, err := tc.nextMessage(80 * time.Millisecond); err == nil {
		t.Fatalf("unexpected WindowUpdate below threshold: %T", msg.GetUnion())
	}
	ch.mu.Lock()
	remaining := ch.recv.Remaining()
	ch.mu.Unlock()
	want := MuxChannelWindow - frames*frameSize
	if remaining != want {
		t.Fatalf("remaining after one-byte reads = %d, want %d", remaining, want)
	}
}

func TestMuxPeerTextTrimsWhitespaceConsistently(t *testing.T) {
	c := &Conn{opts: DialOpts{Password: "secret"}}
	if got := c.muxPeerText(" \t\n hello world \r\n "); got != "hello world" {
		t.Fatalf("muxPeerText trimmed = %q", got)
	}
	long := "  " + strings.Repeat("a", muxMaxPeerTextBytes+100) + "  "
	got := c.muxPeerText(long)
	if len(got) > muxMaxPeerTextBytes || got != strings.TrimSpace(got) || !strings.HasPrefix(got, "a") {
		t.Fatalf("long muxPeerText len=%d prefix=%q", len(got), got[:min(len(got), 4)])
	}
	if got := c.muxPeerText("  secret  "); strings.Contains(got, "secret") {
		t.Fatalf("muxPeerText leaked secret: %q", got)
	}
}

func TestDialTunnelLoginErrorContentSanitizedBounded(t *testing.T) {
	cases := []struct {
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
			loginError: "Failed to access remote host 10.0.0.9:22\x1b[31m pw " + strings.Repeat("x", 700),
			want:       "Failed to access remote host 10.0.0.9:22",
			forbid:     []string{"\x1b", " pw", "pw "},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts, _ := startMockLoginPeer(t, mockLoginPeerConfig{loginError: tc.loginError})
			result, err := DialTunnel(opts, "localhost", 22, true)
			if err == nil {
				if result != nil && result.Mux != nil {
					_ = result.Mux.Close()
				}
				if result != nil && result.Legacy != nil {
					_ = result.Legacy.Close()
				}
				t.Fatal("DialTunnel succeeded despite LoginResponse.error")
			}
			if result != nil {
				if result.Mux != nil {
					_ = result.Mux.Close()
				}
				if result.Legacy != nil {
					_ = result.Legacy.Close()
				}
				t.Fatalf("login error returned result %+v", result)
			}
			text := err.Error()
			if !strings.Contains(text, tc.want) {
				t.Fatalf("error = %q, want substring %q", text, tc.want)
			}
			for _, bad := range tc.forbid {
				if strings.Contains(text, bad) {
					t.Fatalf("error %q contains forbidden %q", text, bad)
				}
			}
			if len(text) > len("hbb: ")+muxMaxPeerTextBytes {
				t.Fatalf("error length = %d, want bounded", len(text))
			}
			if text != strings.TrimSpace(text) {
				t.Fatalf("error not trimmed: %q", text)
			}
			if strings.Contains(text, "timeout") || strings.Contains(text, "deadline") {
				t.Fatalf("login error misclassified as timeout: %q", text)
			}
		})
	}
}

func TestSecureConnMaxPacketLengthConcurrent(t *testing.T) {
	s := NewSecureConn(&scriptedConn{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if (i+j)%2 == 0 {
					s.SetMaxPacketLength(MuxMaxPacket)
				} else {
					s.SetMaxPacketLength(0)
				}
				if got := s.maxPacketLength(); got <= 0 {
					t.Errorf("maxPacketLength = %d", got)
					return
				}
			}
		}(i)
	}
	wg.Wait()
}

type delayedCloseTestConn struct {
	net.Conn
	delay        time.Duration
	writeStarted chan struct{}
	closeStarted chan struct{}
	writeOnce    sync.Once
	closeOnce    sync.Once
}

func (c *delayedCloseTestConn) Write(p []byte) (int, error) {
	c.writeOnce.Do(func() {
		if c.writeStarted != nil {
			close(c.writeStarted)
		}
	})
	return c.Conn.Write(p)
}

func (c *delayedCloseTestConn) Close() error {
	c.closeOnce.Do(func() {
		if c.closeStarted != nil {
			close(c.closeStarted)
		}
		time.AfterFunc(c.delay, func() { _ = c.Conn.Close() })
	})
	return nil
}

func TestMuxTeardownStopsWritesWithOpenTransport(t *testing.T) {
	clientRaw, peerRaw := net.Pipe()
	defer peerRaw.Close()
	defer clientRaw.Close()
	delayed := &delayedCloseTestConn{
		Conn:         clientRaw,
		delay:        150 * time.Millisecond,
		writeStarted: make(chan struct{}),
		closeStarted: make(chan struct{}),
	}
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 21)
	}
	clientSC := NewSecureConn(delayed)
	peerSC := NewSecureConn(peerRaw)
	clientSC.SetKey(key)
	peerSC.SetKey(key)
	clientSC.SetMaxPacketLength(MuxMaxPacket)
	peerSC.SetMaxPacketLength(MuxMaxPacket)
	conn := &Conn{sc: clientSC, opts: DialOpts{Context: context.Background()}}
	mux := newMuxTunnel(conn)

	for i := 0; i < 40; i++ {
		if err := mux.enqueueControl(&pb.Message{Union: &pb.Message_TestDelay{TestDelay: &pb.TestDelay{Time: int64(i), FromClient: true}}}); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}
	select {
	case <-delayed.writeStarted:
	case <-time.After(time.Second):
		t.Fatal("writeLoop never started writing")
	}
	closeDone := make(chan struct{})
	go func() {
		_ = mux.Close()
		close(closeDone)
	}()
	select {
	case <-delayed.closeStarted:
	case <-time.After(time.Second):
		t.Fatal("teardown did not start closing transport")
	}

	frames := make(chan int, 1)
	go func() {
		count := 0
		for {
			raw, err := peerSC.ReadMessage()
			if err != nil {
				frames <- count
				return
			}
			msg := &pb.Message{}
			if proto.Unmarshal(raw, msg) == nil {
				count++
			}
		}
	}()
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not finish after transport resumed")
	}
	select {
	case count := <-frames:
		if count != 1 {
			t.Fatalf("peer received %d frames, want only the in-flight frame before teardown", count)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("peer did not observe transport close")
	}
	_ = peerRaw.Close()
}

func TestMuxTeardownSendsNoPerChannelCloseFrames(t *testing.T) {
	clientRaw, peerRaw := net.Pipe()
	defer peerRaw.Close()
	defer clientRaw.Close()
	delayed := &delayedCloseTestConn{Conn: clientRaw, delay: 120 * time.Millisecond}
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 31)
	}
	clientSC := NewSecureConn(delayed)
	peerSC := NewSecureConn(peerRaw)
	clientSC.SetKey(key)
	peerSC.SetKey(key)
	clientSC.SetMaxPacketLength(MuxMaxPacket)
	peerSC.SetMaxPacketLength(MuxMaxPacket)
	conn := &Conn{sc: clientSC, opts: DialOpts{Context: context.Background()}}
	mux := newMuxTunnel(conn)

	peerDone := make(chan int, 1)
	go func() {
		closeFrames := 0
		for {
			raw, err := peerSC.ReadMessage()
			if err != nil {
				peerDone <- closeFrames
				return
			}
			msg := &pb.Message{}
			if proto.Unmarshal(raw, msg) != nil {
				continue
			}
			pfc := msg.GetPortForwardChannel()
			if pfc == nil {
				continue
			}
			switch u := pfc.GetUnion().(type) {
			case *pb.PortForwardChannel_Open:
				_ = peerWriteProto(peerSC, &pb.Message{Union: &pb.Message_PortForwardChannel{PortForwardChannel: &pb.PortForwardChannel{
					Union: &pb.PortForwardChannel_Opened{Opened: &pb.PortForwardOpened{
						ChannelId: u.Open.GetChannelId(), Success: true, Window: MuxChannelWindow,
					}},
				}}})
			case *pb.PortForwardChannel_Close:
				closeFrames++
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ch1, err := mux.Open(ctx, "localhost", 22)
	if err != nil {
		t.Fatal(err)
	}
	ch2, err := mux.Open(ctx, "localhost", 23)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch1.WaitOpened(ctx); err != nil {
		t.Fatal(err)
	}
	if err := ch2.WaitOpened(ctx); err != nil {
		t.Fatal(err)
	}
	if err := mux.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case closeFrames := <-peerDone:
		if closeFrames != 0 {
			t.Fatalf("teardown sent %d per-channel Close frames", closeFrames)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("peer did not observe delayed transport close")
	}
	_ = mux.Wait()
}

func peerWriteProto(sc *SecureConn, msg *pb.Message) error {
	data, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	_, err = sc.Write(data)
	return err
}
