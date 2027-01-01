package hbb

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func TestMuxPipeContextCancellationBlockedLocalReadSendsClose(t *testing.T) {
	tc := newMuxTestClient(t)
	ch, _ := tc.openWithPeer("localhost", 22)
	waitCtx, cancelWait := context.WithTimeout(context.Background(), time.Second)
	defer cancelWait()
	if err := ch.WaitOpened(waitCtx); err != nil {
		t.Fatal(err)
	}
	local, user := net.Pipe()
	defer user.Close()
	ctx, cancel := context.WithCancel(context.Background())
	pipeDone := make(chan error, 1)
	go func() { pipeDone <- ch.PipeContext(ctx, local) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-pipeDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("PipeContext error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("PipeContext did not return after cancellation")
	}
	frame := tc.expectChannel()
	if closeFrame := frame.GetClose(); closeFrame == nil || closeFrame.GetChannelId() != ch.ID() {
		t.Fatalf("peer frame after cancellation = %T, want Close", frame.GetUnion())
	}
	tc.expectNoChannelFrame(80 * time.Millisecond)
	if _, err := ch.Write([]byte("after-cancel")); err == nil {
		t.Fatal("Write after cancellation succeeded")
	}
	tc.expectNoChannelFrame(80 * time.Millisecond)
}

func TestMuxPipeContextCancellationBlockedCreditDropsQueuedSendsClose(t *testing.T) {
	tc := newMuxTestClient(t)
	ch := tc.openChannel("localhost", 22)
	if tc.expectChannel().GetOpen() == nil {
		t.Fatal("missing Open")
	}
	if err := tc.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Opened{
		Opened: &pb.PortForwardOpened{ChannelId: ch.ID(), Success: true, Window: MuxInitialWindow},
	}}); err != nil {
		t.Fatal(err)
	}
	waitCtx, cancelWait := context.WithTimeout(context.Background(), time.Second)
	defer cancelWait()
	if err := ch.WaitOpened(waitCtx); err != nil {
		t.Fatal(err)
	}
	local, user := net.Pipe()
	defer user.Close()
	ctx, cancel := context.WithCancel(context.Background())
	pipeDone := make(chan error, 1)
	go func() { pipeDone <- ch.PipeContext(ctx, local) }()
	writeDone := make(chan error, 1)
	go func() {
		_, err := user.Write(bytes.Repeat([]byte{'a'}, 2*MuxMaxFrame))
		writeDone <- err
	}()
	frame := tc.expectChannel()
	data := frame.GetData()
	if data == nil || data.GetChannelId() != ch.ID() || len(data.GetData()) != MuxMaxFrame {
		t.Fatalf("first peer frame = %T, want MuxMaxFrame Data", frame.GetUnion())
	}
	// The local writer still has data pending; the channel is now blocked on
	// exhausted credit. Cancellation must drop anything queued, not flush it.
	cancel()
	select {
	case err := <-pipeDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("PipeContext error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("PipeContext did not return after credit-blocked cancellation")
	}
	select {
	case <-writeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("local writer did not unblock after cancellation")
	}
	frame = tc.expectChannel()
	if closeFrame := frame.GetClose(); closeFrame == nil || closeFrame.GetChannelId() != ch.ID() {
		t.Fatalf("peer frame after cancellation = %T, want Close", frame.GetUnion())
	}
	if msg, err := tc.nextMessage(80 * time.Millisecond); err == nil {
		t.Fatalf("peer received frame after Close: %T", msg.GetUnion())
	}
}

func TestMuxKeepaliveDuringContinuousOutboundTrafficWithSilentPeer(t *testing.T) {
	oldTimeout, oldKeep := muxReadTimeout, muxKeepaliveInterval
	muxReadTimeout = 120 * time.Millisecond
	muxKeepaliveInterval = 40 * time.Millisecond
	defer func() {
		muxReadTimeout = oldTimeout
		muxKeepaliveInterval = oldKeep
	}()
	keepalives := make(chan *pb.TestDelay, 16)
	opts, _ := startMockLoginPeer(t, mockLoginPeerConfig{
		features: &pb.Features{PortForwardMux: true},
		after: func(sc *SecureConn, _ *pb.LoginRequest) error {
			for {
				raw, err := sc.ReadMessage()
				if err != nil {
					return nil
				}
				msg := &pb.Message{}
				if proto.Unmarshal(raw, msg) != nil {
					continue
				}
				if td := msg.GetTestDelay(); td != nil && td.GetFromClient() {
					select {
					case keepalives <- td:
					default:
					}
					out, err := proto.Marshal(&pb.Message{Union: &pb.Message_TestDelay{TestDelay: td}})
					if err != nil {
						return err
					}
					if _, err := sc.Write(out); err != nil {
						return nil
					}
					continue
				}
				pfc := msg.GetPortForwardChannel()
				if pfc == nil {
					continue
				}
				if open := pfc.GetOpen(); open != nil {
					out, err := proto.Marshal(&pb.Message{Union: &pb.Message_PortForwardChannel{PortForwardChannel: &pb.PortForwardChannel{
						Union: &pb.PortForwardChannel_Opened{Opened: &pb.PortForwardOpened{
							ChannelId: open.GetChannelId(), Success: true, Window: MuxChannelWindow,
						}},
					}}})
					if err != nil {
						return err
					}
					if _, err := sc.Write(out); err != nil {
						return nil
					}
				}
			}
		},
	})
	result, err := DialTunnel(opts, "localhost", 22, true)
	if err != nil {
		t.Fatalf("DialTunnel: %v", err)
	}
	if result.Mux == nil {
		t.Fatal("DialTunnel returned no mux")
	}
	defer func() {
		_ = result.Mux.Close()
		_ = result.Mux.Wait()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ch, err := result.Mux.Open(ctx, "localhost", 22)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.WaitOpened(ctx); err != nil {
		t.Fatal(err)
	}
	writing := make(chan error, 1)
	go func() {
		for i := 0; i < 30; i++ {
			if _, err := ch.Write([]byte{'x'}); err != nil {
				writing <- err
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		writing <- nil
	}()
	select {
	case td := <-keepalives:
		if !td.GetFromClient() {
			t.Fatalf("keepalive FromClient = false, want true")
		}
	case <-time.After(time.Second):
		t.Fatal("client did not send keepalive during continuous outbound traffic")
	}
	select {
	case <-result.Mux.Done():
		t.Fatalf("tunnel died during continuous outbound traffic: %v", result.Mux.Err())
	case <-time.After(240 * time.Millisecond):
	}
	select {
	case err := <-writing:
		if err != nil {
			t.Fatalf("channel write failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("outbound writer did not finish")
	}
}

func TestMuxSmallOpenedWindowDoesNotStallUpload(t *testing.T) {
	const window = 96 << 10
	var peerMu sync.Mutex
	opts, _ := startMockLoginPeer(t, mockLoginPeerConfig{
		features: &pb.Features{PortForwardMux: true},
		after: func(sc *SecureConn, _ *pb.LoginRequest) error {
			var recv *RecvWindow
			for {
				raw, err := sc.ReadMessage()
				if err != nil {
					return nil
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
					peerMu.Lock()
					recv = NewRecvWindow(window)
					peerMu.Unlock()
					out, err := proto.Marshal(&pb.Message{Union: &pb.Message_PortForwardChannel{PortForwardChannel: &pb.PortForwardChannel{
						Union: &pb.PortForwardChannel_Opened{Opened: &pb.PortForwardOpened{
							ChannelId: u.Open.GetChannelId(), Success: true, Window: window,
						}},
					}}})
					if err != nil {
						return err
					}
					if _, err := sc.Write(out); err != nil {
						return nil
					}
				case *pb.PortForwardChannel_Data:
					peerMu.Lock()
					ok := recv.Accept(len(u.Data.GetData()))
					var add uint32
					var update bool
					if ok {
						add, update = recv.Drained(len(u.Data.GetData()))
					}
					peerMu.Unlock()
					if !ok {
						return errors.New("peer receive window exceeded")
					}
					if update {
						out, err := proto.Marshal(&pb.Message{Union: &pb.Message_PortForwardChannel{PortForwardChannel: &pb.PortForwardChannel{
							Union: &pb.PortForwardChannel_WindowUpdate{WindowUpdate: &pb.PortForwardWindowUpdate{
								ChannelId: u.Data.GetChannelId(), Add: add,
							}},
						}}})
						if err != nil {
							return err
						}
						if _, err := sc.Write(out); err != nil {
							return nil
						}
					}
				}
			}
		},
	})
	result, err := DialTunnel(opts, "localhost", 22, true)
	if err != nil {
		t.Fatalf("DialTunnel: %v", err)
	}
	if result.Mux == nil {
		t.Fatal("DialTunnel returned no mux")
	}
	defer func() {
		_ = result.Mux.Close()
		_ = result.Mux.Wait()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ch, err := result.Mux.Open(ctx, "localhost", 22)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.WaitOpened(ctx); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{'z'}, 512<<10)
	writeDone := make(chan error, 1)
	go func() {
		_, err := ch.Write(payload)
		writeDone <- err
	}()
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("upload stalled with %dKiB window: %v", window>>10, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upload stalled with small advertised window")
	}
}

func TestMuxPipeContextCancellationBlockedLocalWriteSendsClose(t *testing.T) {
	tc := newMuxTestClient(t)
	ch, _ := tc.openWithPeer("localhost", 22)
	waitCtx, cancelWait := context.WithTimeout(context.Background(), time.Second)
	defer cancelWait()
	if err := ch.WaitOpened(waitCtx); err != nil {
		t.Fatal(err)
	}
	local, user := net.Pipe()
	defer user.Close()
	ctx, cancel := context.WithCancel(context.Background())
	pipeDone := make(chan error, 1)
	go func() { pipeDone <- ch.PipeContext(ctx, local) }()
	if err := tc.sendData(ch.ID(), bytes.Repeat([]byte{'b'}, MuxMaxFrame)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-pipeDone:
		if !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("PipeContext error = %v, want cancellation close", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("PipeContext did not return after cancellation while local write blocked")
	}
	frame := tc.expectChannel()
	if closeFrame := frame.GetClose(); closeFrame == nil || closeFrame.GetChannelId() != ch.ID() {
		t.Fatalf("peer frame after cancellation = %T, want Close", frame.GetUnion())
	}
	tc.expectNoChannelFrame(80 * time.Millisecond)
}

type muxStalledLocal struct {
	writeStarted chan struct{}
	writeOnce    sync.Once
	closed       chan struct{}
	closeOnce    sync.Once
}

func newMuxStalledLocal() *muxStalledLocal {
	return &muxStalledLocal{writeStarted: make(chan struct{}), closed: make(chan struct{})}
}

func (l *muxStalledLocal) Read([]byte) (int, error) {
	<-l.closed
	return 0, net.ErrClosed
}

func (l *muxStalledLocal) Write(p []byte) (int, error) {
	l.writeOnce.Do(func() { close(l.writeStarted) })
	<-l.closed
	return 0, io.ErrClosedPipe
}

func (l *muxStalledLocal) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func TestMuxPipeContextPeerCloseStalledLocalWriterCancel(t *testing.T) {
	tc := newMuxTestClient(t)
	ch, _ := tc.openWithPeer("localhost", 22)
	waitCtx, cancelWait := context.WithTimeout(context.Background(), time.Second)
	defer cancelWait()
	if err := ch.WaitOpened(waitCtx); err != nil {
		t.Fatal(err)
	}
	local := newMuxStalledLocal()
	ctx, cancel := context.WithCancel(context.Background())
	pipeDone := make(chan error, 1)
	go func() { pipeDone <- ch.PipeContext(ctx, local) }()
	if err := tc.sendData(ch.ID(), bytes.Repeat([]byte{'p'}, 512)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-local.writeStarted:
	case <-time.After(time.Second):
		t.Fatal("pipe never blocked writing to stalled local")
	}
	if err := tc.sendClose(ch.ID()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for !ch.isPeerClose() {
		if time.Now().After(deadline) {
			t.Fatal("peer Close was not applied")
		}
		time.Sleep(time.Millisecond)
	}
	// Let the watcher observe the peer Close before cancellation; it must keep
	// observing ctx even though ch.done is already closed.
	time.Sleep(30 * time.Millisecond)
	select {
	case err := <-pipeDone:
		t.Fatalf("PipeContext returned before cancellation: %v", err)
	default:
	}
	start := time.Now()
	cancel()
	select {
	case err := <-pipeDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("PipeContext error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("PipeContext did not return after cancellation with peer Close and stalled local writer")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancellation took %v, want prompt return", elapsed)
	}
	select {
	case <-local.closed:
	default:
		t.Fatal("cancellation did not close stalled local stream")
	}
	tc.expectNoChannelFrame(80 * time.Millisecond)
}

type muxGateWriteConn struct {
	net.Conn
	blockNext    atomic.Bool
	started      chan struct{}
	release      chan struct{}
	pipeFinished atomic.Bool
	violation    atomic.Bool
}

func (c *muxGateWriteConn) Write(p []byte) (int, error) {
	if c.blockNext.CompareAndSwap(true, false) {
		close(c.started)
		<-c.release
		if c.pipeFinished.Load() {
			c.violation.Store(true)
		}
	}
	return c.Conn.Write(p)
}

func TestMuxWriteLoopDoesNotWriteFrameAfterCancel(t *testing.T) {
	clientRaw, peerRaw := net.Pipe()
	defer peerRaw.Close()
	defer clientRaw.Close()
	gated := &muxGateWriteConn{
		Conn:    clientRaw,
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 41)
	}
	clientSC := NewSecureConn(gated)
	peerSC := NewSecureConn(peerRaw)
	clientSC.SetKey(key)
	peerSC.SetKey(key)
	clientSC.SetMaxPacketLength(MuxMaxPacket)
	peerSC.SetMaxPacketLength(MuxMaxPacket)
	conn := &Conn{sc: clientSC, opts: DialOpts{Context: context.Background()}}
	mux := newMuxTunnel(conn)
	defer func() {
		_ = mux.Close()
		_ = mux.Wait()
		_ = peerSC.Close()
	}()
	peerDone := make(chan struct{})
	go func() {
		defer close(peerDone)
		for {
			raw, err := peerSC.ReadMessage()
			if err != nil {
				return
			}
			msg := &pb.Message{}
			if proto.Unmarshal(raw, msg) != nil {
				continue
			}
			if pfc := msg.GetPortForwardChannel(); pfc != nil {
				if open := pfc.GetOpen(); open != nil {
					out, err := proto.Marshal(&pb.Message{Union: &pb.Message_PortForwardChannel{PortForwardChannel: &pb.PortForwardChannel{
						Union: &pb.PortForwardChannel_Opened{Opened: &pb.PortForwardOpened{
							ChannelId: open.GetChannelId(), Success: true, Window: MuxChannelWindow,
						}},
					}}})
					if err != nil {
						return
					}
					if _, err := peerSC.Write(out); err != nil {
						return
					}
				}
			}
		}
	}()
	openCtx, cancelOpen := context.WithTimeout(context.Background(), time.Second)
	defer cancelOpen()
	ch, err := mux.Open(openCtx, "localhost", 22)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.WaitOpened(openCtx); err != nil {
		t.Fatal(err)
	}
	local, user := net.Pipe()
	defer user.Close()
	ctx, cancel := context.WithCancel(context.Background())
	pipeDone := make(chan error, 1)
	go func() { pipeDone <- ch.PipeContext(ctx, local) }()
	gated.blockNext.Store(true)
	writeDone := make(chan error, 1)
	go func() {
		_, err := user.Write([]byte("blocked-frame"))
		writeDone <- err
	}()
	select {
	case <-gated.started:
	case <-time.After(time.Second):
		t.Fatal("writeLoop did not reach gated data write")
	}
	cancel()
	select {
	case err := <-pipeDone:
		gated.pipeFinished.Store(true)
		t.Logf("PipeContext returned before gated write released: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(gated.release)
	select {
	case err := <-pipeDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("PipeContext error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("PipeContext did not return after gated write released")
	}
	select {
	case <-writeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("local writer did not unblock after cancellation")
	}
	if gated.violation.Load() {
		t.Fatal("writeLoop sent a frame after cancellation completed")
	}
	_ = peerDone
}
