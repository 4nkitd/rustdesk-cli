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

type muxGatedHarness struct {
	t           *testing.T
	mux         *MuxTunnel
	gate        *muxGateWriteConn
	peerSC      *SecureConn
	frames      chan *pb.Message
	releaseOnce sync.Once
}

func newMuxGatedHarness(t *testing.T) *muxGatedHarness {
	t.Helper()
	clientRaw, peerRaw := net.Pipe()
	gate := &muxGateWriteConn{
		Conn:    clientRaw,
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 51)
	}
	clientSC := NewSecureConn(gate)
	peerSC := NewSecureConn(peerRaw)
	clientSC.SetKey(key)
	peerSC.SetKey(key)
	clientSC.SetMaxPacketLength(MuxMaxPacket)
	peerSC.SetMaxPacketLength(MuxMaxPacket)
	conn := &Conn{sc: clientSC, opts: DialOpts{Context: context.Background(), Password: "mux-secret"}}
	mux := newMuxTunnel(conn)
	h := &muxGatedHarness{
		t:      t,
		mux:    mux,
		gate:   gate,
		peerSC: peerSC,
		frames: make(chan *pb.Message, 8192),
	}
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
			h.frames <- msg
			if pfc := msg.GetPortForwardChannel(); pfc != nil {
				if open := pfc.GetOpen(); open != nil {
					out, err := proto.Marshal(&pb.Message{Union: &pb.Message_PortForwardChannel{
						PortForwardChannel: &pb.PortForwardChannel{
							Union: &pb.PortForwardChannel_Opened{Opened: &pb.PortForwardOpened{
								ChannelId: open.GetChannelId(), Success: true, Window: MuxChannelWindow,
							}},
						},
					}})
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
	t.Cleanup(func() {
		h.unblock()
		_ = mux.Close()
		_ = mux.Wait()
		_ = peerSC.Close()
		<-peerDone
	})
	return h
}

func (h *muxGatedHarness) unblock() {
	h.releaseOnce.Do(func() { close(h.gate.release) })
}

func (h *muxGatedHarness) open(port int32) *MuxChannel {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	ch, err := h.mux.Open(ctx, "localhost", port)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := ch.WaitOpened(ctx); err != nil {
		h.t.Fatal(err)
	}
	return ch
}

func (h *muxGatedHarness) nextFrame(timeout time.Duration) (*pb.Message, bool) {
	h.t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case msg := <-h.frames:
		return msg, true
	case <-timer.C:
		return nil, false
	}
}

func TestMuxPipeContextPreCanceledDropsQueuedFrames(t *testing.T) {
	h := newMuxGatedHarness(t)
	anchor := h.open(1)
	h.gate.blockNext.Store(true)
	if _, err := anchor.Write([]byte("anchor")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-h.gate.started:
	case <-time.After(time.Second):
		t.Fatal("writeLoop did not block on anchor")
	}
	ch, err := h.mux.Open(context.Background(), "localhost", 2222)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ch.Write([]byte("queued-data")); err != nil {
		t.Fatal(err)
	}
	local := &muxPreCancelLocal{closed: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	go func() { done <- ch.PipeContext(ctx, local) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("PipeContext error = %v, want context.Canceled", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("pre-canceled PipeContext blocked while queued frames were pending")
	}
	select {
	case <-local.closed:
	default:
		t.Fatal("pre-canceled PipeContext did not close local stream")
	}
	if local.used.Load() {
		t.Fatal("pre-canceled PipeContext ran pipe I/O on local stream")
	}
	h.unblock()
	deadline := time.Now().Add(2 * time.Second)
	for {
		msg, ok := h.nextFrame(time.Until(deadline))
		if !ok {
			t.Fatal("did not receive Close after pre-canceled context")
		}
		pfc := msg.GetPortForwardChannel()
		if pfc == nil {
			continue
		}
		switch u := pfc.GetUnion().(type) {
		case *pb.PortForwardChannel_Open:
			if u.Open.GetChannelId() == ch.ID() {
				t.Fatal("queued Open was written after pre-cancel")
			}
		case *pb.PortForwardChannel_Data:
			if u.Data.GetChannelId() == ch.ID() {
				t.Fatal("queued Data was written after pre-cancel")
			}
		case *pb.PortForwardChannel_Close:
			if u.Close.GetChannelId() == ch.ID() {
				timer := time.NewTimer(40 * time.Millisecond)
				defer timer.Stop()
				for {
					select {
					case msg := <-h.frames:
						if pfc := msg.GetPortForwardChannel(); pfc != nil {
							if data := pfc.GetData(); data != nil && data.GetChannelId() == ch.ID() {
								t.Fatal("Data written after Close")
							}
							if open := pfc.GetOpen(); open != nil && open.GetChannelId() == ch.ID() {
								t.Fatal("Open written after Close")
							}
						}
					case <-timer.C:
						return
					}
				}
			}
		}
	}
}

type muxPreCancelLocal struct {
	closed chan struct{}
	once   sync.Once
	used   atomic.Bool
}

func (l *muxPreCancelLocal) Read([]byte) (int, error) {
	l.used.Store(true)
	<-l.closed
	return 0, net.ErrClosed
}

func (l *muxPreCancelLocal) Write(p []byte) (int, error) {
	l.used.Store(true)
	return 0, io.ErrClosedPipe
}

func (l *muxPreCancelLocal) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func TestMuxDataQueueSaturationNoDeadlockWithCloseAndCancel(t *testing.T) {
	h := newMuxGatedHarness(t)
	anchor := h.open(1)
	chCancel := h.open(2)
	chClose := h.open(3)
	for len(h.frames) > 0 {
		<-h.frames
	}

	local, user := net.Pipe()
	defer user.Close()
	ctx, cancel := context.WithCancel(context.Background())
	pipeDone := make(chan error, 1)
	go func() { pipeDone <- chCancel.PipeContext(ctx, local) }()

	h.gate.blockNext.Store(true)
	if _, err := anchor.Write([]byte("anchor")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-h.gate.started:
	case <-time.After(time.Second):
		t.Fatal("writeLoop did not block on anchor")
	}
	for i := 0; i < MuxDataQueueFrames; i++ {
		ch := chCancel
		if i%2 != 0 {
			ch = chClose
		}
		if _, err := ch.Write([]byte{'q', byte(i)}); err != nil {
			t.Fatalf("fill frame %d: %v", i, err)
		}
	}
	cancelWriteDone := make(chan error, 1)
	go func() {
		_, err := chCancel.Write([]byte("blocked-cancel"))
		cancelWriteDone <- err
	}()
	closeWriteDone := make(chan error, 1)
	go func() {
		_, err := chClose.Write([]byte("blocked-close"))
		closeWriteDone <- err
	}()
	waitProducerBlocked := func(ch *MuxChannel) {
		t.Helper()
		deadline := time.Now().Add(time.Second)
		for {
			if !ch.outMu.TryLock() {
				return
			}
			ch.outMu.Unlock()
			if time.Now().After(deadline) {
				t.Fatal("producer did not block on full data queue")
			}
			time.Sleep(time.Millisecond)
		}
	}
	waitProducerBlocked(chCancel)
	waitProducerBlocked(chClose)

	cancel()
	closeDone := make(chan error, 1)
	go func() { closeDone <- chClose.Close() }()
	deadline := time.Now().Add(time.Second)
	for !chCancel.isTerminated() {
		if time.Now().After(deadline) {
			t.Fatal("cancellation did not mark channel terminated")
		}
		time.Sleep(time.Millisecond)
	}
	h.unblock()

	waitDone := func(name string, ch <-chan error) error {
		t.Helper()
		select {
		case err := <-ch:
			return err
		case <-time.After(3 * time.Second):
			t.Fatalf("%s did not complete after full-queue cancellation/close", name)
			return nil
		}
	}
	if err := waitDone("PipeContext", pipeDone); !errors.Is(err, context.Canceled) {
		t.Fatalf("PipeContext error = %v, want context.Canceled", err)
	}
	if err := waitDone("cancelled writer", cancelWriteDone); err == nil {
		t.Fatal("blocked writer succeeded after cancellation")
	}
	if err := waitDone("closing writer", closeWriteDone); err != nil {
		t.Fatalf("blocked writer before clean Close failed: %v", err)
	}
	if err := waitDone("Close", closeDone); err != nil {
		t.Fatalf("Close error = %v", err)
	}

	closedCancel, closedClose := false, false
	closeDeadline := time.Now().Add(3 * time.Second)
	for !closedCancel || !closedClose {
		msg, ok := h.nextFrame(time.Until(closeDeadline))
		if !ok {
			t.Fatalf("missing Close frames: cancel=%v close=%v", closedCancel, closedClose)
		}
		pfc := msg.GetPortForwardChannel()
		if pfc == nil {
			continue
		}
		switch u := pfc.GetUnion().(type) {
		case *pb.PortForwardChannel_Data:
			if u.Data.GetChannelId() == chCancel.ID() {
				t.Fatal("cancelled channel wrote queued Data")
			}
		case *pb.PortForwardChannel_Close:
			if u.Close.GetChannelId() == chCancel.ID() {
				closedCancel = true
			}
			if u.Close.GetChannelId() == chClose.ID() {
				closedClose = true
			}
		}
	}
	_ = user
}

func TestMuxChannelFrameOrderOpenDataClose(t *testing.T) {
	t.Run("sequential", func(t *testing.T) {
		tc := newMuxTestClient(t)
		ch := tc.openChannel("localhost", 22)
		if _, err := ch.Write([]byte("first")); err != nil {
			t.Fatal(err)
		}
		if _, err := ch.Write([]byte("second")); err != nil {
			t.Fatal(err)
		}
		if err := ch.Close(); err != nil {
			t.Fatal(err)
		}
		if open := tc.expectChannel().GetOpen(); open == nil || open.GetChannelId() != ch.ID() {
			t.Fatalf("first frame is not Open: %+v", open)
		}
		if data := tc.expectChannel().GetData(); data == nil || data.GetChannelId() != ch.ID() || string(data.GetData()) != "first" {
			t.Fatalf("second frame is not first Data: %+v", data)
		}
		if data := tc.expectChannel().GetData(); data == nil || data.GetChannelId() != ch.ID() || string(data.GetData()) != "second" {
			t.Fatalf("third frame is not second Data: %+v", data)
		}
		if closeFrame := tc.expectChannel().GetClose(); closeFrame == nil || closeFrame.GetChannelId() != ch.ID() {
			t.Fatalf("last frame is not Close: %+v", closeFrame)
		}
		tc.expectNoChannelFrame(50 * time.Millisecond)
	})

	t.Run("concurrent writes before close", func(t *testing.T) {
		tc := newMuxTestClient(t)
		ch := tc.openChannel("localhost", 22)
		const writers = 8
		payloads := make(map[string]bool)
		var wg sync.WaitGroup
		for i := 0; i < writers; i++ {
			payload := bytes.Repeat([]byte{byte('A' + i)}, 128+i)
			payloads[string(payload)] = true
			wg.Add(1)
			go func(p []byte) {
				defer wg.Done()
				if _, err := ch.Write(p); err != nil {
					t.Errorf("Write: %v", err)
				}
			}(payload)
		}
		wg.Wait()
		if err := ch.Close(); err != nil {
			t.Fatal(err)
		}
		if open := tc.expectChannel().GetOpen(); open == nil || open.GetChannelId() != ch.ID() {
			t.Fatal("Open was not first")
		}
		seen := 0
		for {
			frame := tc.expectChannel()
			if data := frame.GetData(); data != nil {
				if !payloads[string(data.GetData())] {
					t.Fatalf("unexpected/interleaved Data payload: %q", data.GetData())
				}
				delete(payloads, string(data.GetData()))
				seen++
				continue
			}
			if closeFrame := frame.GetClose(); closeFrame != nil {
				if closeFrame.GetChannelId() != ch.ID() {
					t.Fatalf("unexpected Close for %d", closeFrame.GetChannelId())
				}
				break
			}
			t.Fatalf("unexpected frame before Close: %T", frame.GetUnion())
		}
		if seen != writers || len(payloads) != 0 {
			t.Fatalf("saw %d whole Data frames, remaining %d", seen, len(payloads))
		}
		tc.expectNoChannelFrame(50 * time.Millisecond)
	})
}

type muxTapConn struct {
	net.Conn
	mu         sync.Mutex
	pending    []byte
	frameAfter bool
	observed   *atomic.Bool
	violation  atomic.Bool
	closeSeen  atomic.Bool
}

func (c *muxTapConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.pending) == 0 {
		c.frameAfter = c.observed.Load()
	}
	c.pending = append(c.pending, p...)
	for len(c.pending) > 0 {
		headLen, payloadLen, ok := decodeFrameHeader(c.pending)
		if !ok || len(c.pending) < headLen+payloadLen {
			break
		}
		total := headLen + payloadLen
		payload := c.pending[headLen:total]
		after := c.frameAfter || c.observed.Load()
		msg := &pb.Message{}
		if proto.Unmarshal(payload, msg) == nil {
			if pfc := msg.GetPortForwardChannel(); pfc != nil {
				switch pfc.GetUnion().(type) {
				case *pb.PortForwardChannel_Data, *pb.PortForwardChannel_Open:
					if after {
						c.violation.Store(true)
					}
				case *pb.PortForwardChannel_Close:
					c.closeSeen.Store(true)
				}
			}
		}
		c.pending = c.pending[total:]
		if len(c.pending) > 0 {
			c.frameAfter = c.observed.Load()
		}
	}
	if len(c.pending) == 0 {
		c.pending = nil
	}
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func TestMuxCancellationWriterRaceNoFramesAfterCancel(t *testing.T) {
	for iter := 0; iter < 25; iter++ {
		observed := &atomic.Bool{}
		clientRaw, peerRaw := net.Pipe()
		tap := &muxTapConn{Conn: clientRaw, observed: observed}
		clientSC := NewSecureConn(tap)
		peerSC := NewSecureConn(peerRaw)
		clientSC.SetMaxPacketLength(MuxMaxPacket)
		peerSC.SetMaxPacketLength(MuxMaxPacket)
		conn := &Conn{sc: clientSC, opts: DialOpts{Context: context.Background()}}
		mux := newMuxTunnel(conn)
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
						out, err := proto.Marshal(&pb.Message{Union: &pb.Message_PortForwardChannel{
							PortForwardChannel: &pb.PortForwardChannel{
								Union: &pb.PortForwardChannel_Opened{Opened: &pb.PortForwardOpened{
									ChannelId: open.GetChannelId(), Success: true, Window: MuxChannelWindow,
								}},
							},
						}})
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
		cleanup := func() {
			_ = mux.Close()
			_ = mux.Wait()
			_ = peerSC.Close()
			<-peerDone
		}

		openCtx, cancelOpen := context.WithTimeout(context.Background(), time.Second)
		ch, err := mux.Open(openCtx, "localhost", 22)
		if err == nil {
			err = ch.WaitOpened(openCtx)
		}
		cancelOpen()
		if err != nil {
			cleanup()
			t.Fatalf("iter %d open: %v", iter, err)
		}
		local, user := net.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		pipeDone := make(chan error, 1)
		go func() { pipeDone <- ch.PipeContext(ctx, local) }()
		started := make(chan struct{})
		var startOnce sync.Once
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			payload := bytes.Repeat([]byte{'x'}, 256)
			for {
				if _, err := user.Write(payload); err != nil {
					return
				}
				startOnce.Do(func() { close(started) })
			}
		}()
		go func() {
			defer wg.Done()
			for {
				if _, err := ch.Write([]byte("direct")); err != nil {
					return
				}
			}
		}()
		select {
		case <-started:
		case <-time.After(time.Second):
			cancel()
			cleanup()
			t.Fatalf("iter %d: pipe writer never started", iter)
		}
		cancel()
		select {
		case err := <-pipeDone:
			if !errors.Is(err, context.Canceled) {
				cleanup()
				t.Fatalf("iter %d: PipeContext error = %v", iter, err)
			}
		case <-time.After(2 * time.Second):
			cleanup()
			t.Fatalf("iter %d: PipeContext did not return after cancel", iter)
		}
		observed.Store(true)
		writersDone := make(chan struct{})
		go func() {
			wg.Wait()
			close(writersDone)
		}()
		select {
		case <-writersDone:
		case <-time.After(2 * time.Second):
			cleanup()
			t.Fatalf("iter %d: writers did not stop after cancel", iter)
		}
		closeDeadline := time.Now().Add(time.Second)
		for !tap.closeSeen.Load() && time.Now().Before(closeDeadline) {
			time.Sleep(time.Millisecond)
		}
		if !tap.closeSeen.Load() {
			cleanup()
			t.Fatalf("iter %d: cancellation Close was not sent", iter)
		}
		time.Sleep(2 * time.Millisecond)
		if tap.violation.Load() {
			cleanup()
			t.Fatalf("iter %d: Data/Open frame written after cancellation observed", iter)
		}
		_ = user.Close()
		cleanup()
	}
}
