package hbb

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func TestMuxChargeAndEffectiveWindow(t *testing.T) {
	if got := muxCharge(0); got != MuxMinFrameCharge {
		t.Fatalf("charge(0) = %d", got)
	}
	if got := muxCharge(63); got != MuxMinFrameCharge {
		t.Fatalf("charge(63) = %d", got)
	}
	if got := muxCharge(MuxMinFrameCharge); got != MuxMinFrameCharge {
		t.Fatalf("charge(64) = %d", got)
	}
	if got := muxCharge(1000); got != 1000 {
		t.Fatalf("charge(1000) = %d", got)
	}
	if got := effectiveWindow(0); got != MuxInitialWindow {
		t.Fatalf("effectiveWindow(0) = %d", got)
	}
	if got := effectiveWindow(MuxInitialWindow - 1); got != MuxInitialWindow {
		t.Fatalf("effectiveWindow(initial-1) = %d", got)
	}
	if got := effectiveWindow(MuxChannelWindow); got != MuxChannelWindow {
		t.Fatalf("effectiveWindow(channel) = %d", got)
	}
}

func TestRecvWindowAccounting(t *testing.T) {
	r := NewRecvWindow(0)
	if r.Remaining() != MuxInitialWindow {
		t.Fatalf("remaining = %d, want %d", r.Remaining(), MuxInitialWindow)
	}
	if !r.Accept(100) {
		t.Fatal("Accept rejected within window")
	}
	if r.Remaining() != MuxInitialWindow-100 {
		t.Fatalf("remaining = %d after accept", r.Remaining())
	}
	if r.Accept(1) != true {
		t.Fatal("Accept rejected small charge")
	}
	if r.Remaining() != MuxInitialWindow-164 {
		t.Fatalf("remaining = %d after min-charge accept", r.Remaining())
	}
	if r.Accept(MuxInitialWindow) {
		t.Fatal("Accept allowed over-window data")
	}
	if r.Remaining() != MuxInitialWindow-164 {
		t.Fatalf("failed Accept changed remaining to %d", r.Remaining())
	}
	threshold := r.Threshold()
	if threshold != MuxInitialWindow/2 {
		t.Fatalf("initial threshold = %d, want %d", threshold, MuxInitialWindow/2)
	}
	if add, ok := r.Drained(threshold - MuxMinFrameCharge); ok || add != 0 {
		t.Fatalf("Drained below threshold = %d,%v", add, ok)
	}
	add, ok := r.Drained(MuxMinFrameCharge)
	if !ok || add != uint32(threshold) {
		t.Fatalf("Drained at threshold = %d,%v", add, ok)
	}
	if want := MuxInitialWindow - 164 + threshold; r.Remaining() != want {
		t.Fatalf("remaining after restore = %d, want %d", r.Remaining(), want)
	}
	maxInt := uint64(^uint(0) >> 1)
	maxWindow := uint64(math.MaxUint32)
	if maxInt < maxWindow {
		maxWindow = maxInt
	}
	r.Grant(math.MaxUint32)
	if uint64(r.Remaining()) != maxWindow {
		t.Fatalf("Grant saturation remaining = %d, want %d", r.Remaining(), maxWindow)
	}

	wide := NewRecvWindow(MuxChannelWindow)
	if !wide.Accept(MuxChannelWindow) {
		t.Fatal("wide window rejected full window")
	}
	if wide.Accept(1) {
		t.Fatal("wide window allowed overflow")
	}
	if add, ok := wide.Drained(MuxChannelWindow); !ok || add != MuxChannelWindow {
		t.Fatalf("wide drain = %d,%v", add, ok)
	}
	if wide.Remaining() != MuxChannelWindow {
		t.Fatalf("wide remaining = %d", wide.Remaining())
	}
}

func TestEffectiveWindowSaturatesAndDrainedCharge(t *testing.T) {
	maxInt := uint64(^uint(0) >> 1)
	want := uint64(math.MaxUint32)
	if maxInt < want {
		want = maxInt
	}
	if got := effectiveWindow(math.MaxUint32); uint64(got) != want {
		t.Fatalf("effectiveWindow(MaxUint32) = %d, want %d", got, want)
	}
	wide := NewRecvWindow(math.MaxUint32)
	if got := uint64(wide.Remaining()); got != want {
		t.Fatalf("NewRecvWindow(MaxUint32).Remaining = %d, want %d", got, want)
	}
	if !wide.Accept(MuxInitialWindow) {
		t.Fatal("wide window rejected initial frame")
	}
	wide.Grant(math.MaxUint32)
	if got := uint64(wide.Remaining()); got != want {
		t.Fatalf("Grant(MaxUint32) remaining = %d, want %d", got, want)
	}

	r := NewRecvWindow(0)
	if !r.Accept(100) {
		t.Fatal("Accept(100) rejected")
	}
	if add, ok := r.DrainedCharge(100); ok || add != 0 {
		t.Fatalf("DrainedCharge(100) = %d,%v, want no update", add, ok)
	}
	threshold := r.Threshold()
	if add, ok := r.DrainedCharge(threshold - 100); !ok || add != uint32(threshold) {
		t.Fatalf("DrainedCharge threshold = %d,%v", add, ok)
	}
	if want := MuxInitialWindow - 100 + threshold; r.Remaining() != want {
		t.Fatalf("remaining after DrainedCharge = %d, want %d", r.Remaining(), want)
	}
}

func TestRecvWindowSmallerAdvertisedWindowReplenishesBeforeExhaustion(t *testing.T) {
	for _, window := range []uint32{MuxInitialWindow, 96 << 10, 100 << 10, MuxChannelWindow} {
		name := fmt.Sprintf("%dKiB", window>>10)
		t.Run(name, func(t *testing.T) {
			r := NewRecvWindow(window)
			effective := effectiveWindow(window)
			wantThreshold := effective / 2
			if wantThreshold < MuxMinFrameCharge {
				wantThreshold = MuxMinFrameCharge
			}
			if wantThreshold > MuxUpdateThreshold {
				wantThreshold = MuxUpdateThreshold
			}
			if got := r.Threshold(); got != wantThreshold {
				t.Fatalf("threshold = %d, want %d", got, wantThreshold)
			}
			if r.Threshold() > effective/2 && effective > 2*MuxMinFrameCharge {
				t.Fatalf("threshold %d too high for window %d", r.Threshold(), effective)
			}
			sent := 0
			chunk := MuxMaxFrame
			for sent < 4*int(window) {
				if !r.Accept(chunk) {
					t.Fatalf("window stalled after %d bytes (remaining=%d threshold=%d)", sent, r.Remaining(), r.Threshold())
				}
				add, ok := r.Drained(chunk)
				if ok {
					r.Grant(add)
				}
				sent += chunk
			}
			if r.Threshold() != MuxUpdateThreshold && window >= MuxChannelWindow {
				t.Fatalf("standard window threshold changed to %d", r.Threshold())
			}
		})
	}
}

func TestSendCreditCapBlockRefundRaiseOnce(t *testing.T) {
	credit := NewSendCredit(MuxInitialWindow)
	credit.Add(math.MaxUint32)
	if avail := credit.Available(); avail != MuxMaxSendCredit {
		t.Fatalf("cap after Add = %d, want %d", avail, MuxMaxSendCredit)
	}
	allow, err := credit.Take(MuxMaxFrame, nil)
	if err != nil || allow != MuxMaxFrame {
		t.Fatalf("Take = %d,%v", allow, err)
	}
	credit.Refund(allow - muxCharge(1000))
	if avail := credit.Available(); avail != MuxMaxSendCredit-1000 {
		t.Fatalf("credit after refund = %d, want %d", avail, MuxMaxSendCredit-1000)
	}

	blocked := NewSendCredit(32)
	done := make(chan struct{})
	result := make(chan int, 1)
	go func() {
		allow, err := blocked.Take(MuxMaxFrame, done)
		if err != nil {
			result <- -1
			return
		}
		result <- allow
	}()
	select {
	case got := <-result:
		t.Fatalf("Take completed without minimum credit: %d", got)
	case <-time.After(30 * time.Millisecond):
	}
	blocked.Refund(32)
	select {
	case got := <-result:
		if got != MuxMinFrameCharge {
			t.Fatalf("Take after refund = %d, want %d", got, MuxMinFrameCharge)
		}
	case <-time.After(time.Second):
		t.Fatal("Take did not wake after refund")
	}
	close(done)
	if _, err := blocked.Take(MuxMaxFrame, done); !errors.Is(err, errMuxSendStopped) {
		t.Fatalf("Take after done error = %v", err)
	}

	raise := NewSendCredit(MuxInitialWindow)
	first, _ := raise.Take(MuxInitialWindow, nil)
	if first != MuxInitialWindow {
		t.Fatalf("initial Take = %d", first)
	}
	raise.RaiseOnce(MuxChannelWindow)
	if avail := raise.Available(); avail != MuxChannelWindow-MuxInitialWindow {
		t.Fatalf("RaiseOnce available = %d, want %d", avail, MuxChannelWindow-MuxInitialWindow)
	}
	raise.RaiseOnce(MuxChannelWindow)
	if avail := raise.Available(); avail != MuxChannelWindow-MuxInitialWindow {
		t.Fatalf("duplicate RaiseOnce changed credit to %d", avail)
	}
	raise.RaiseOnce(0)
	if avail := raise.Available(); avail != MuxChannelWindow-MuxInitialWindow {
		t.Fatalf("RaiseOnce after raised changed credit to %d", avail)
	}
}

type muxTestClient struct {
	t        *testing.T
	mux      *MuxTunnel
	conn     *Conn
	clientSC *SecureConn
	peerSC   *SecureConn
	peerRaw  net.Conn
	frames   chan *pb.Message
	readErr  chan error
	readDone chan struct{}
}

func newMuxTestClient(t *testing.T) *muxTestClient {
	t.Helper()
	clientRaw, peerRaw := net.Pipe()
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	clientSC := NewSecureConn(clientRaw)
	peerSC := NewSecureConn(peerRaw)
	clientSC.SetKey(key)
	peerSC.SetKey(key)
	clientSC.SetMaxPacketLength(MuxMaxPacket)
	conn := &Conn{sc: clientSC, opts: DialOpts{Context: context.Background(), Password: "mux-secret"}}
	tc := &muxTestClient{
		t:        t,
		conn:     conn,
		clientSC: clientSC,
		peerSC:   peerSC,
		peerRaw:  peerRaw,
		frames:   make(chan *pb.Message, 8192),
		readErr:  make(chan error, 1),
		readDone: make(chan struct{}),
	}
	tc.mux = newMuxTunnel(conn)
	go func() {
		defer close(tc.readDone)
		defer close(tc.frames)
		for {
			raw, err := peerSC.ReadMessage()
			if err != nil {
				select {
				case tc.readErr <- err:
				default:
				}
				return
			}
			msg := &pb.Message{}
			if err := proto.Unmarshal(raw, msg); err != nil {
				select {
				case tc.readErr <- err:
				default:
				}
				return
			}
			tc.frames <- msg
		}
	}()
	t.Cleanup(func() {
		_ = tc.mux.Close()
		_ = tc.mux.Wait()
		_ = peerSC.Close()
		<-tc.readDone
	})
	return tc
}

func (tc *muxTestClient) sendMessage(msg *pb.Message) error {
	data, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	_, err = tc.peerSC.Write(data)
	return err
}

func (tc *muxTestClient) sendChannel(channel *pb.PortForwardChannel) error {
	return tc.sendMessage(&pb.Message{Union: &pb.Message_PortForwardChannel{PortForwardChannel: channel}})
}

func (tc *muxTestClient) nextMessage(timeout time.Duration) (*pb.Message, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case msg, ok := <-tc.frames:
		if !ok {
			select {
			case err := <-tc.readErr:
				return nil, err
			default:
				return nil, io.EOF
			}
		}
		return msg, nil
	case <-timer.C:
		return nil, errors.New("timed out waiting for peer message")
	}
}

func (tc *muxTestClient) expectMessage(timeout time.Duration) *pb.Message {
	tc.t.Helper()
	msg, err := tc.nextMessage(timeout)
	if err != nil {
		tc.t.Fatalf("next message: %v", err)
	}
	return msg
}

func (tc *muxTestClient) expectChannel() *pb.PortForwardChannel {
	tc.t.Helper()
	msg := tc.expectMessage(2 * time.Second)
	channel := msg.GetPortForwardChannel()
	if channel == nil {
		tc.t.Fatalf("expected PortForwardChannel, got %T", msg.GetUnion())
	}
	return channel
}

func (tc *muxTestClient) expectNoChannelFrame(wait time.Duration) {
	tc.t.Helper()
	msg, err := tc.nextMessage(wait)
	if err == nil {
		tc.t.Fatalf("unexpected message %T", msg.GetUnion())
	}
	if !strings.Contains(err.Error(), "timed out") {
		tc.t.Fatalf("peer read failed: %v", err)
	}
}

func (tc *muxTestClient) openChannel(host string, port int32) *MuxChannel {
	tc.t.Helper()
	ch, err := tc.mux.Open(context.Background(), host, port)
	if err != nil {
		tc.t.Fatalf("Open: %v", err)
	}
	return ch
}

func (tc *muxTestClient) openWithPeer(host string, port int32) (*MuxChannel, *pb.PortForwardChannel) {
	tc.t.Helper()
	ch := tc.openChannel(host, port)
	open := tc.expectChannel()
	if open.GetOpen() == nil {
		tc.t.Fatalf("expected Open, got %T", open.GetUnion())
	}
	if err := tc.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Opened{
		Opened: &pb.PortForwardOpened{ChannelId: ch.ID(), Success: true, Window: MuxChannelWindow},
	}}); err != nil {
		tc.t.Fatalf("send Opened: %v", err)
	}
	return ch, open
}

func (tc *muxTestClient) sendData(id int32, data []byte) error {
	return tc.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Data{
		Data: &pb.PortForwardData{ChannelId: id, Data: data},
	}})
}

func (tc *muxTestClient) sendClose(id int32) error {
	return tc.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Close{
		Close: &pb.PortForwardClose{ChannelId: id},
	}})
}

func (tc *muxTestClient) sendWindowUpdate(id int32, add uint32) error {
	return tc.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_WindowUpdate{
		WindowUpdate: &pb.PortForwardWindowUpdate{ChannelId: id, Add: add},
	}})
}

func TestMuxOpenOrderingPreOpenedCreditAndWaitOpened(t *testing.T) {
	tc := newMuxTestClient(t)
	ch := tc.openChannel("example.internal", 2222)
	openFrame := tc.expectChannel()
	open := openFrame.GetOpen()
	if open == nil {
		t.Fatalf("first frame is %T, want Open", openFrame.GetUnion())
	}
	if open.GetChannelId() != ch.ID() || open.GetHost() != "example.internal" || open.GetPort() != 2222 || open.GetWindow() != MuxChannelWindow {
		t.Fatalf("Open = %+v", open)
	}

	payload := bytes.Repeat([]byte{0x5a}, MuxInitialWindow)
	n, err := ch.Write(payload)
	if err != nil || n != len(payload) {
		t.Fatalf("pre-Opened Write = %d, %v", n, err)
	}
	dataFrame := tc.expectChannel()
	data := dataFrame.GetData()
	if data == nil || data.GetChannelId() != ch.ID() || !bytes.Equal(data.GetData(), payload) {
		t.Fatalf("expected Data after Open, got %T", dataFrame.GetUnion())
	}

	writeDone := make(chan error, 1)
	go func() {
		_, err := ch.Write([]byte("x"))
		writeDone <- err
	}()
	select {
	case err := <-writeDone:
		t.Fatalf("Write beyond pre-Opened 64KiB credit returned %v", err)
	case <-time.After(40 * time.Millisecond):
	}

	if err := tc.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Opened{
		Opened: &pb.PortForwardOpened{ChannelId: ch.ID(), Success: true, Window: MuxChannelWindow},
	}}); err != nil {
		t.Fatalf("send Opened: %v", err)
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := ch.WaitOpened(waitCtx); err != nil {
		t.Fatalf("WaitOpened: %v", err)
	}
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("Write after Opened: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Write did not resume after Opened")
	}
	dataFrame = tc.expectChannel()
	if got := dataFrame.GetData(); got == nil || string(got.GetData()) != "x" {
		t.Fatalf("expected Data x, got %T", dataFrame.GetUnion())
	}
}

func TestMuxDuplicateOpenedDoesNotRaiseCreditAgain(t *testing.T) {
	tc := newMuxTestClient(t)
	ch := tc.openChannel("localhost", 80)
	if tc.expectChannel().GetOpen() == nil {
		t.Fatal("expected Open")
	}
	opened := &pb.PortForwardChannel{Union: &pb.PortForwardChannel_Opened{
		Opened: &pb.PortForwardOpened{ChannelId: ch.ID(), Success: true, Window: MuxChannelWindow},
	}}
	if err := tc.sendChannel(opened); err != nil {
		t.Fatal(err)
	}
	if err := tc.sendChannel(opened); err != nil {
		t.Fatal(err)
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := ch.WaitOpened(waitCtx); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{1}, MuxMaxSendCredit)
	if n, err := ch.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("Write full window = %d, %v", n, err)
	}
	received := 0
	for received < len(payload) {
		frame := tc.expectChannel()
		data := frame.GetData()
		if data == nil {
			t.Fatalf("got frame %T", frame.GetUnion())
		}
		received += len(data.GetData())
	}
	if err := tc.sendChannel(opened); err != nil {
		t.Fatal(err)
	}
	writeDone := make(chan error, 1)
	go func() {
		_, err := ch.Write([]byte("z"))
		writeDone <- err
	}()
	select {
	case err := <-writeDone:
		t.Fatalf("duplicate Opened raised credit again: %v", err)
	case <-time.After(40 * time.Millisecond):
	}
}

func TestMuxRefusalRemovesOnlyThatChannelAndSanitizesMessage(t *testing.T) {
	tc := newMuxTestClient(t)
	ch1 := tc.openChannel("localhost", 1)
	if tc.expectChannel().GetOpen().GetChannelId() != ch1.ID() {
		t.Fatal("missing Open ch1")
	}
	ch2 := tc.openChannel("localhost", 2)
	if tc.expectChannel().GetOpen().GetChannelId() != ch2.ID() {
		t.Fatal("missing Open ch2")
	}
	reason := "No permission of IP tunneling\n\x1b[31m mux-secret " + strings.Repeat("x", 600)
	if err := tc.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Opened{
		Opened: &pb.PortForwardOpened{ChannelId: ch1.ID(), Success: false, Message: reason},
	}}); err != nil {
		t.Fatal(err)
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err := ch1.WaitOpened(waitCtx)
	var refusal *MuxOpenError
	if !errors.As(err, &refusal) {
		t.Fatalf("WaitOpened error = %T %v, want refusal", err, err)
	}
	if !strings.Contains(refusal.Message, "No permission of IP tunneling") {
		t.Fatalf("refusal missing authoritative text: %q", refusal.Message)
	}
	if strings.ContainsAny(refusal.Message, "\n\x1b") || strings.Contains(refusal.Message, "mux-secret") {
		t.Fatalf("refusal not sanitized: %q", refusal.Message)
	}
	if len(refusal.Message) > muxMaxPeerTextBytes {
		t.Fatalf("refusal length = %d", len(refusal.Message))
	}
	if _, err := ch1.Write([]byte("x")); err == nil {
		t.Fatal("Write on refused channel succeeded")
	} else if !errors.As(err, &refusal) {
		t.Fatalf("Write error = %T %v, want refusal", err, err)
	}

	if err := tc.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Opened{
		Opened: &pb.PortForwardOpened{ChannelId: ch2.ID(), Success: true, Window: MuxChannelWindow},
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := ch2.Write([]byte("ok")); err != nil {
		t.Fatalf("other channel Write: %v", err)
	}
	frame := tc.expectChannel()
	if data := frame.GetData(); data == nil || data.GetChannelId() != ch2.ID() || string(data.GetData()) != "ok" {
		t.Fatalf("expected Data on ch2 without Close echo, got %T", frame.GetUnion())
	}
}

func TestMuxMaxChannelsAndIDWrap(t *testing.T) {
	tc := newMuxTestClient(t)
	channels := make([]*MuxChannel, 0, MuxMaxChannels)
	for i := 0; i < MuxMaxChannels; i++ {
		ch := tc.openChannel("localhost", int32(i+1))
		channels = append(channels, ch)
		frame := tc.expectChannel()
		if frame.GetOpen() == nil {
			t.Fatalf("frame %d is %T, want Open", i, frame.GetUnion())
		}
	}
	if _, err := tc.mux.Open(context.Background(), "localhost", 99); err == nil {
		t.Fatal("Open beyond 256 channels succeeded")
	}
	if err := channels[0].Close(); err != nil {
		t.Fatal(err)
	}
	frame := tc.expectChannel()
	if frame.GetClose() == nil || frame.GetClose().GetChannelId() != channels[0].ID() {
		t.Fatalf("expected Close, got %T", frame.GetUnion())
	}
	replacement, err := tc.mux.Open(context.Background(), "localhost", 100)
	if err != nil {
		t.Fatalf("Open after close: %v", err)
	}
	if replacement.ID() != channels[len(channels)-1].ID()+1 {
		t.Fatalf("replacement id = %d", replacement.ID())
	}
	if tc.expectChannel().GetOpen().GetChannelId() != replacement.ID() {
		t.Fatal("missing replacement Open")
	}

	wrap := newMuxTestClient(t)
	live := newMuxChannel(wrap.mux, math.MinInt32)
	wrap.mux.mu.Lock()
	wrap.mux.channels[math.MinInt32] = live
	wrap.mux.nextID = math.MaxInt32
	wrap.mux.mu.Unlock()
	first, err := wrap.mux.Open(context.Background(), "localhost", 1)
	if err != nil {
		t.Fatalf("wrap open first: %v", err)
	}
	if first.ID() != math.MaxInt32 {
		t.Fatalf("first wrap id = %d, want %d", first.ID(), int32(math.MaxInt32))
	}
	if wrap.expectChannel().GetOpen().GetChannelId() != first.ID() {
		t.Fatal("missing first wrap Open")
	}
	second, err := wrap.mux.Open(context.Background(), "localhost", 2)
	if err != nil {
		t.Fatalf("wrap open second: %v", err)
	}
	if second.ID() != math.MinInt32+1 {
		t.Fatalf("second wrap id = %d, want %d (skip live min)", second.ID(), int32(math.MinInt32+1))
	}
}

func TestMuxTestDelayEchoExactAndIgnoreFromClient(t *testing.T) {
	tc := newMuxTestClient(t)
	sent := &pb.TestDelay{Time: 123456789, FromClient: false, LastDelay: 7, TargetBitrate: 9}
	if err := tc.sendMessage(&pb.Message{Union: &pb.Message_TestDelay{TestDelay: sent}}); err != nil {
		t.Fatal(err)
	}
	msg := tc.expectMessage(2 * time.Second)
	echo := msg.GetTestDelay()
	if echo == nil || !proto.Equal(sent, echo) {
		t.Fatalf("TestDelay echo = %+v, want identical %+v", echo, sent)
	}
	if err := tc.sendMessage(&pb.Message{Union: &pb.Message_TestDelay{TestDelay: &pb.TestDelay{
		Time: 42, FromClient: true, LastDelay: 1,
	}}}); err != nil {
		t.Fatal(err)
	}
	tc.expectNoChannelFrame(80 * time.Millisecond)
}

func TestMuxReadTimeoutFailsTunnel(t *testing.T) {
	old := muxReadTimeout
	muxReadTimeout = 60 * time.Millisecond
	defer func() { muxReadTimeout = old }()

	tc := newMuxTestClient(t)
	done := make(chan error, 1)
	go func() { done <- tc.mux.Wait() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read timeout did not fail tunnel")
		}
		if !strings.Contains(err.Error(), "timeout") && !strings.Contains(err.Error(), "deadline") {
			t.Fatalf("read timeout error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("tunnel did not time out")
	}
}

func TestMuxCloseReasonSanitizedAndFatal(t *testing.T) {
	tc := newMuxTestClient(t)
	ch := tc.openChannel("localhost", 22)
	reason := "closed\tby peer mux-secret " + strings.Repeat("y", 600)
	if err := tc.sendMessage(&pb.Message{Union: &pb.Message_Misc{Misc: &pb.Misc{
		Union: &pb.Misc_CloseReason{CloseReason: reason},
	}}}); err != nil {
		t.Fatal(err)
	}
	err := tc.mux.Wait()
	if err == nil {
		t.Fatal("CloseReason did not fail tunnel")
	}
	text := err.Error()
	if !strings.Contains(text, "closedby peer") && !strings.Contains(text, "closed by peer") {
		t.Fatalf("CloseReason error missing reason: %q", text)
	}
	if strings.Contains(text, "mux-secret") || strings.ContainsAny(text, "\t\x1b") {
		t.Fatalf("CloseReason error not sanitized: %q", text)
	}
	if len(text) > muxMaxPeerTextBytes+64 {
		t.Fatalf("CloseReason error too long: %d", len(text))
	}
	if _, err := ch.Write([]byte("x")); err == nil {
		t.Fatal("channel Write after CloseReason succeeded")
	} else {
		var closed *MuxClosedError
		if !errors.As(err, &closed) {
			t.Fatalf("channel error = %T %v, want MuxClosedError", err, err)
		}
	}
}

func TestMuxMalformedProtoSkipped(t *testing.T) {
	tc := newMuxTestClient(t)
	if _, err := tc.peerSC.Write([]byte{0xff, 0xff, 0xff, 0x01, 0x02}); err != nil {
		t.Fatal(err)
	}
	sent := &pb.TestDelay{Time: 777, FromClient: false}
	if err := tc.sendMessage(&pb.Message{Union: &pb.Message_TestDelay{TestDelay: sent}}); err != nil {
		t.Fatal(err)
	}
	echo := tc.expectMessage(2 * time.Second).GetTestDelay()
	if echo == nil || !proto.Equal(sent, echo) {
		t.Fatalf("tunnel did not survive malformed protobuf: %+v", echo)
	}
	select {
	case <-tc.mux.Done():
		t.Fatal("malformed protobuf ended tunnel")
	default:
	}
}

func TestMuxOversizedHeaderAndCryptoFailureAreFatal(t *testing.T) {
	t.Run("size", func(t *testing.T) {
		tc := newMuxTestClient(t)
		var header [4]byte
		encoded := encodeHeader(header[:], MuxMaxPacket+1)
		wire := append([]byte(nil), encoded...)
		if _, err := tc.peerRaw.Write(wire); err != nil {
			t.Fatalf("write oversized header: %v", err)
		}
		err := tc.mux.Wait()
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
			t.Fatalf("oversized header error = %v", err)
		}
	})
	t.Run("crypto", func(t *testing.T) {
		tc := newMuxTestClient(t)
		var header [4]byte
		encoded := encodeHeader(header[:], 64)
		wire := append(append([]byte(nil), encoded...), bytes.Repeat([]byte{0xAA}, 64)...)
		if _, err := tc.peerRaw.Write(wire); err != nil {
			t.Fatalf("write bad ciphertext: %v", err)
		}
		start := time.Now()
		err := tc.mux.Wait()
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("crypto failure took %v, want immediate decrypt error", elapsed)
		}
		if err == nil {
			t.Fatal("bad ciphertext did not fail tunnel")
		}
		if !strings.Contains(err.Error(), "decryption failed") && !strings.Contains(err.Error(), "decrypt") {
			t.Fatalf("crypto failure error = %v, want decrypt/framing error", err)
		}
		if strings.Contains(err.Error(), "malformed") || strings.Contains(err.Error(), "timeout") || strings.Contains(err.Error(), "deadline") {
			t.Fatalf("crypto failure misclassified: %v", err)
		}
	})
}

func TestMuxOverWindowViolationClosesOnlyChannel(t *testing.T) {
	tc := newMuxTestClient(t)
	ch1, _ := tc.openWithPeer("localhost", 1)
	ch2, _ := tc.openWithPeer("localhost", 2)
	for i := 0; i < 4; i++ {
		if err := tc.sendData(ch1.ID(), bytes.Repeat([]byte{byte(i)}, MuxMaxFrame)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tc.sendData(ch1.ID(), []byte{1}); err != nil {
		t.Fatal(err)
	}
	closeFrame := tc.expectChannel()
	if closeFrame.GetClose() == nil || closeFrame.GetClose().GetChannelId() != ch1.ID() {
		t.Fatalf("violation frame = %T, want Close for ch1", closeFrame.GetUnion())
	}
	var violation *MuxWindowViolationError
	buf := make([]byte, 8)
	if _, err := ch1.Read(buf); !errors.As(err, &violation) {
		t.Fatalf("violated channel Read error = %T %v, want violation", err, err)
	}
	select {
	case <-tc.mux.Done():
		t.Fatal("violation ended tunnel")
	default:
	}
	if _, err := ch2.Write([]byte("alive")); err != nil {
		t.Fatalf("other channel Write: %v", err)
	}
	frame := tc.expectChannel()
	if data := frame.GetData(); data == nil || data.GetChannelId() != ch2.ID() || string(data.GetData()) != "alive" {
		t.Fatalf("expected ch2 Data, got %T", frame.GetUnion())
	}
	if err := tc.sendData(ch2.ID(), []byte("peer")); err != nil {
		t.Fatal(err)
	}
	readDone := make(chan error, 1)
	readBuf := make([]byte, 4)
	go func() {
		_, err := io.ReadFull(ch2, readBuf)
		readDone <- err
	}()
	select {
	case err := <-readDone:
		if err != nil || string(readBuf) != "peer" {
			t.Fatalf("ch2 Read = %q, %v", readBuf, err)
		}
	case <-time.After(time.Second):
		t.Fatal("ch2 Read blocked after other channel violation")
	}
}

func TestMuxWindowUpdatesAndWithheldCredit(t *testing.T) {
	tc := newMuxTestClient(t)
	ch, _ := tc.openWithPeer("localhost", 22)
	waitCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := ch.WaitOpened(waitCtx); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{3}, MuxMaxSendCredit)
	writeResult := make(chan error, 1)
	go func() {
		_, err := ch.Write(payload)
		writeResult <- err
	}()
	select {
	case err := <-writeResult:
		if err != nil {
			t.Fatalf("full-window Write: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("full-window Write did not finish")
	}
	received := 0
	for received < len(payload) {
		frame := tc.expectChannel()
		data := frame.GetData()
		if data == nil {
			t.Fatalf("expected Data, got %T", frame.GetUnion())
		}
		received += len(data.GetData())
	}
	nextWrite := make(chan error, 1)
	go func() {
		_, err := ch.Write([]byte("w"))
		nextWrite <- err
	}()
	select {
	case err := <-nextWrite:
		t.Fatalf("Write beyond withheld window returned %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if err := tc.sendWindowUpdate(ch.ID(), MuxUpdateThreshold); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-nextWrite:
		if err != nil {
			t.Fatalf("Write after WindowUpdate: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Write did not resume after WindowUpdate")
	}
	frame := tc.expectChannel()
	if data := frame.GetData(); data == nil || string(data.GetData()) != "w" {
		t.Fatalf("expected Data w, got %T", frame.GetUnion())
	}
}

func TestMuxPipeLocalEOFPeerCloseAndNoEcho(t *testing.T) {
	t.Run("local eof sends one close", func(t *testing.T) {
		tc := newMuxTestClient(t)
		ch, _ := tc.openWithPeer("localhost", 22)
		waitCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := ch.WaitOpened(waitCtx); err != nil {
			t.Fatal(err)
		}
		local, user := net.Pipe()
		defer user.Close()
		pipeDone := make(chan error, 1)
		go func() { pipeDone <- ch.Pipe(local) }()
		if _, err := user.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		frame := tc.expectChannel()
		if data := frame.GetData(); data == nil || string(data.GetData()) != "hello" {
			t.Fatalf("expected Data hello, got %T", frame.GetUnion())
		}
		user.Close()
		select {
		case err := <-pipeDone:
			if err != nil {
				t.Fatalf("Pipe local EOF = %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Pipe did not finish on local EOF")
		}
		closeFrame := tc.expectChannel()
		if closeFrame.GetClose() == nil || closeFrame.GetClose().GetChannelId() != ch.ID() {
			t.Fatalf("expected Close, got %T", closeFrame.GetUnion())
		}
		tc.expectNoChannelFrame(80 * time.Millisecond)
	})

	t.Run("peer close sends no close", func(t *testing.T) {
		tc := newMuxTestClient(t)
		ch, _ := tc.openWithPeer("localhost", 22)
		waitCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := ch.WaitOpened(waitCtx); err != nil {
			t.Fatal(err)
		}
		local, user := net.Pipe()
		defer user.Close()
		pipeDone := make(chan error, 1)
		go func() { pipeDone <- ch.Pipe(local) }()
		if err := tc.sendData(ch.ID(), []byte("frompeer")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len("frompeer"))
		if _, err := io.ReadFull(user, buf); err != nil || string(buf) != "frompeer" {
			t.Fatalf("local read = %q, %v", buf, err)
		}
		if err := tc.sendClose(ch.ID()); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-pipeDone:
			if err != nil {
				t.Fatalf("Pipe peer close = %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Pipe did not finish on peer close")
		}
		readBuf := make([]byte, 1)
		user.SetReadDeadline(time.Now().Add(time.Second))
		if n, err := user.Read(readBuf); err == nil || n != 0 {
			t.Fatalf("local socket remained open after peer Close: n=%d err=%v", n, err)
		}
		tc.expectNoChannelFrame(80 * time.Millisecond)
	})

	t.Run("peer close drains queued data to slow local", func(t *testing.T) {
		tc := newMuxTestClient(t)
		ch, _ := tc.openWithPeer("localhost", 22)
		waitCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := ch.WaitOpened(waitCtx); err != nil {
			t.Fatal(err)
		}
		local, user := net.Pipe()
		defer user.Close()
		pipeDone := make(chan error, 1)
		go func() { pipeDone <- ch.Pipe(local) }()
		payload := bytes.Repeat([]byte{0xab}, MuxMaxFrame)
		if err := tc.sendData(ch.ID(), payload); err != nil {
			t.Fatal(err)
		}
		if err := tc.sendClose(ch.ID()); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-pipeDone:
			t.Fatalf("Pipe returned before local read: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(user, got); err != nil {
			t.Fatalf("local read after peer Close: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatal("local payload truncated or corrupted after peer Close")
		}
		select {
		case err := <-pipeDone:
			if err != nil {
				t.Fatalf("Pipe peer Close after drain = %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Pipe did not finish after peer Close drained")
		}
		user.SetReadDeadline(time.Now().Add(time.Second))
		var b [1]byte
		if n, err := user.Read(b[:]); err != io.EOF || n != 0 {
			t.Fatalf("local EOF after drain = %d, %v", n, err)
		}
	})

	t.Run("peer close preserves pending partial read", func(t *testing.T) {
		tc := newMuxTestClient(t)
		ch, _ := tc.openWithPeer("localhost", 22)
		waitCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := ch.WaitOpened(waitCtx); err != nil {
			t.Fatal(err)
		}
		payload := []byte("partial-pending")
		if err := tc.sendData(ch.ID(), payload); err != nil {
			t.Fatal(err)
		}
		if err := tc.sendClose(ch.ID()); err != nil {
			t.Fatal(err)
		}
		first := make([]byte, 5)
		if _, err := io.ReadFull(ch, first); err != nil || string(first) != string(payload[:5]) {
			t.Fatalf("partial read = %q, %v", first, err)
		}
		rest := make([]byte, len(payload)-len(first))
		if _, err := io.ReadFull(ch, rest); err != nil || string(rest) != string(payload[len(first):]) {
			t.Fatalf("rest read = %q, %v", rest, err)
		}
		var b [1]byte
		if n, err := ch.Read(b[:]); err != io.EOF || n != 0 {
			t.Fatalf("final read = %d, %v, want EOF", n, err)
		}
	})

	t.Run("refusal wakes pipe with typed error", func(t *testing.T) {
		tc := newMuxTestClient(t)
		ch := tc.openChannel("localhost", 22)
		if tc.expectChannel().GetOpen() == nil {
			t.Fatal("expected Open")
		}
		local, user := net.Pipe()
		defer user.Close()
		pipeDone := make(chan error, 1)
		go func() { pipeDone <- ch.Pipe(local) }()
		if err := tc.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Opened{
			Opened: &pb.PortForwardOpened{ChannelId: ch.ID(), Success: false, Message: "Port forward target not authorized"},
		}}); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-pipeDone:
			var refusal *MuxOpenError
			if !errors.As(err, &refusal) || !strings.Contains(err.Error(), "Port forward target not authorized") {
				t.Fatalf("Pipe refusal error = %T %v", err, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Pipe did not wake on refusal")
		}
		tc.expectNoChannelFrame(80 * time.Millisecond)
	})
}

func TestMuxTunnelDropUnblocksAllChannels(t *testing.T) {
	tc := newMuxTestClient(t)
	ch1, _ := tc.openWithPeer("localhost", 1)
	ch2, _ := tc.openWithPeer("localhost", 2)
	waitCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := ch1.WaitOpened(waitCtx); err != nil {
		t.Fatal(err)
	}
	if err := ch2.WaitOpened(waitCtx); err != nil {
		t.Fatal(err)
	}
	local1, user1 := net.Pipe()
	defer user1.Close()
	pipeDone := make(chan error, 1)
	go func() { pipeDone <- ch1.Pipe(local1) }()
	writeDone := make(chan error, 1)
	go func() {
		_, err := ch2.Write(bytes.Repeat([]byte{1}, MuxMaxSendCredit))
		if err == nil {
			_, err = ch2.Write([]byte("blocked"))
		}
		writeDone <- err
	}()
	time.Sleep(30 * time.Millisecond)
	if err := tc.peerSC.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-pipeDone:
		var closed *MuxClosedError
		if !errors.As(err, &closed) {
			t.Fatalf("Pipe error = %T %v, want MuxClosedError", err, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Pipe did not unblock on tunnel drop")
	}
	select {
	case err := <-writeDone:
		var closed *MuxClosedError
		if !errors.As(err, &closed) {
			t.Fatalf("Write error = %T %v, want MuxClosedError", err, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Write did not unblock on tunnel drop")
	}
	if err := tc.mux.Wait(); err == nil {
		t.Fatal("Wait returned nil after drop")
	}
	if _, err := tc.mux.Open(context.Background(), "localhost", 3); err == nil {
		t.Fatal("Open succeeded on failed tunnel")
	} else {
		var closed *MuxClosedError
		if !errors.As(err, &closed) {
			t.Fatalf("Open error = %T %v, want MuxClosedError", err, err)
		}
	}
}

func TestMuxConcurrentMultiChannelPipeBothWays(t *testing.T) {
	tc := newMuxTestClient(t)
	type peerChannel struct {
		id         int32
		credit     *SendCredit
		recv       *RecvWindow
		echo       chan []byte
		stopWriter chan struct{}
	}
	state := map[int32]*peerChannel{}
	var peerMu sync.Mutex
	stopPeer := make(chan struct{})
	var peerWG sync.WaitGroup
	var writerWG sync.WaitGroup
	defer func() {
		close(stopPeer)
		peerWG.Wait()
		peerMu.Lock()
		for _, st := range state {
			select {
			case <-st.stopWriter:
			default:
				close(st.stopWriter)
			}
		}
		peerMu.Unlock()
		writerWG.Wait()
	}()

	peerWG.Add(1)
	go func() {
		defer peerWG.Done()
		for {
			var msg *pb.Message
			var ok bool
			select {
			case <-stopPeer:
				return
			case msg, ok = <-tc.frames:
				if !ok {
					return
				}
			}
			pfc := msg.GetPortForwardChannel()
			if pfc == nil {
				continue
			}
			switch u := pfc.GetUnion().(type) {
			case *pb.PortForwardChannel_Open:
				id := u.Open.GetChannelId()
				st := &peerChannel{
					id:         id,
					credit:     NewSendCredit(MuxChannelWindow),
					recv:       NewRecvWindow(MuxChannelWindow),
					echo:       make(chan []byte, 128),
					stopWriter: make(chan struct{}),
				}
				peerMu.Lock()
				state[id] = st
				peerMu.Unlock()
				if err := tc.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Opened{
					Opened: &pb.PortForwardOpened{ChannelId: id, Success: true, Window: MuxChannelWindow},
				}}); err != nil {
					return
				}
				writerWG.Add(1)
				go func(st *peerChannel) {
					defer writerWG.Done()
					for {
						select {
						case <-stopPeer:
							return
						case <-st.stopWriter:
							return
						case chunk := <-st.echo:
							remaining := chunk
							for len(remaining) > 0 {
								allow, err := st.credit.Take(MuxMaxFrame, st.stopWriter)
								if err != nil {
									return
								}
								n := len(remaining)
								if n > allow {
									n = allow
								}
								if n <= 0 {
									st.credit.Refund(allow)
									continue
								}
								st.credit.Refund(allow - muxCharge(n))
								if err := tc.sendData(st.id, remaining[:n]); err != nil {
									return
								}
								remaining = remaining[n:]
							}
						}
					}
				}(st)
			case *pb.PortForwardChannel_Data:
				id := u.Data.GetChannelId()
				peerMu.Lock()
				st := state[id]
				peerMu.Unlock()
				if st == nil {
					continue
				}
				data := append([]byte(nil), u.Data.GetData()...)
				if !st.recv.Accept(len(data)) {
					return
				}
				if add, ok := st.recv.Drained(len(data)); ok {
					if err := tc.sendWindowUpdate(id, add); err != nil {
						return
					}
				}
				select {
				case st.echo <- data:
				case <-stopPeer:
					return
				}
			case *pb.PortForwardChannel_WindowUpdate:
				peerMu.Lock()
				st := state[u.WindowUpdate.GetChannelId()]
				peerMu.Unlock()
				if st != nil {
					st.credit.Add(u.WindowUpdate.GetAdd())
				}
			case *pb.PortForwardChannel_Close:
				peerMu.Lock()
				st := state[u.Close.GetChannelId()]
				delete(state, u.Close.GetChannelId())
				peerMu.Unlock()
				if st != nil {
					select {
					case <-st.stopWriter:
					default:
						close(st.stopWriter)
					}
				}
			}
		}
	}()

	const channels = 3
	const payloadSize = 360 << 10
	payload := make([]byte, payloadSize)
	for i := range payload {
		payload[i] = byte(i * 31)
	}
	var testWG sync.WaitGroup
	errCh := make(chan error, channels*2)
	for i := 0; i < channels; i++ {
		ch := tc.openChannel("localhost", int32(1000+i))
		local, user := net.Pipe()
		pipeDone := make(chan error, 1)
		go func() { pipeDone <- ch.Pipe(local) }()
		writeDone := make(chan error, 1)
		readDone := make(chan []byte, 1)
		go func() {
			_, err := user.Write(payload)
			writeDone <- err
		}()
		go func() {
			got := make([]byte, payloadSize)
			_, err := io.ReadFull(user, got)
			if err != nil {
				errCh <- err
				readDone <- nil
				return
			}
			readDone <- got
		}()
		testWG.Add(1)
		go func() {
			defer testWG.Done()
			select {
			case err := <-writeDone:
				if err != nil {
					errCh <- err
					return
				}
			case <-time.After(15 * time.Second):
				errCh <- errors.New("write timeout")
				return
			}
			select {
			case got := <-readDone:
				if !bytes.Equal(got, payload) {
					errCh <- errors.New("echo payload mismatch")
				}
			case <-time.After(15 * time.Second):
				errCh <- errors.New("read timeout")
				return
			}
			user.Close()
			select {
			case err := <-pipeDone:
				if err != nil {
					errCh <- err
				}
			case <-time.After(5 * time.Second):
				errCh <- errors.New("pipe timeout")
			}
		}()
	}
	finished := make(chan struct{})
	go func() {
		testWG.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(20 * time.Second):
		t.Fatal("concurrent transfer timed out")
	}
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent transfer: %v", err)
		}
	}
}

type mockLoginPeerConfig struct {
	features   *pb.Features
	loginError string
	after      func(sc *SecureConn, login *pb.LoginRequest) error
}

func startMockLoginPeer(t *testing.T, cfg mockLoginPeerConfig) (DialOpts, <-chan *pb.LoginRequest) {
	t.Helper()
	serverPub, serverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerPub, peerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	logins := make(chan *pb.LoginRequest, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				sc := NewSecureConn(conn)
				kp, err := GenerateKeyPair()
				if err != nil {
					return
				}
				idpk, err := proto.Marshal(&pb.IdPk{Id: "test-peer", Pk: kp.Pub})
				if err != nil {
					return
				}
				sid := append(ed25519.Sign(peerPriv, idpk), idpk...)
				data, _ := proto.Marshal(&pb.Message{Union: &pb.Message_SignedId{SignedId: &pb.SignedId{Id: sid}}})
				if _, err := sc.Write(data); err != nil {
					return
				}
				raw, err := sc.ReadMessage()
				if err != nil {
					return
				}
				in := &pb.Message{}
				if err := proto.Unmarshal(raw, in); err != nil {
					return
				}
				pk := in.GetPublicKey()
				if pk == nil {
					return
				}
				key, err := DecryptSymmetricKey(pk.GetSymmetricValue(), pk.GetAsymmetricValue(), kp.Priv)
				if err != nil {
					return
				}
				sc.SetKey(key)
				hashData, _ := proto.Marshal(&pb.Message{Union: &pb.Message_Hash{Hash: &pb.Hash{Salt: "salt123", Challenge: "ch123"}}})
				if _, err := sc.Write(hashData); err != nil {
					return
				}
				raw, err = sc.ReadMessage()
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
				select {
				case logins <- login:
				default:
				}
				want := hashPassword("pw", "salt123", "ch123")
				if !bytes.Equal(login.GetPassword(), want) {
					return
				}
				response := &pb.LoginResponse{}
				if cfg.loginError != "" {
					response.Union = &pb.LoginResponse_Error{Error: cfg.loginError}
				} else {
					response.Union = &pb.LoginResponse_PeerInfo{PeerInfo: &pb.PeerInfo{
						Version: "1.5.5", Platform: "Linux", Hostname: "mock", Features: cfg.features,
					}}
				}
				respData, _ := proto.Marshal(&pb.Message{Union: &pb.Message_LoginResponse{LoginResponse: response}})
				if _, err := sc.Write(respData); err != nil {
					return
				}
				if cfg.loginError == "" && cfg.after != nil {
					_ = cfg.after(sc, login)
				}
			}(conn)
		}
	}()
	peerAddr := ln.Addr().(*net.TCPAddr).AddrPort()
	rv := runMockRendezvous(t, serverPriv, "test-peer", peerAddr, peerPub)
	return DialOpts{
		Server:   rv,
		PeerID:   "test-peer",
		Password: "pw",
		Key:      base64.StdEncoding.EncodeToString(serverPub),
		Timeout:  5 * time.Second,
	}, logins
}

func TestDialTunnelNegotiationFeatureTrue(t *testing.T) {
	opts, logins := startMockLoginPeer(t, mockLoginPeerConfig{
		features: &pb.Features{PortForwardMux: true},
		after: func(sc *SecureConn, _ *pb.LoginRequest) error {
			for {
				if _, err := sc.ReadMessage(); err != nil {
					return err
				}
			}
		},
	})
	result, err := DialTunnel(opts, "remote.internal", 3389, true)
	if err != nil {
		t.Fatalf("DialTunnel: %v", err)
	}
	if result.Mux == nil || result.Legacy != nil {
		t.Fatalf("result = %+v, want mux only", result)
	}
	if got := result.Mux.conn.sc.maxPacketLength(); got != MuxMaxPacket {
		t.Fatalf("mux packet cap = %d, want %d", got, MuxMaxPacket)
	}
	login := <-logins
	pf := login.GetPortForward()
	if pf == nil || !pf.GetMultiplex() || pf.GetHost() != "remote.internal" || pf.GetPort() != 3389 {
		t.Fatalf("login port forward = %+v", pf)
	}
	_ = result.Mux.Close()
	if err := result.Mux.Wait(); err == nil {
		t.Fatal("Wait after Close returned nil")
	}
}

func TestDialTunnelNegotiationLegacyFallbackSameConnection(t *testing.T) {
	for _, tc := range []struct {
		name     string
		features *pb.Features
	}{
		{"nil features", nil},
		{"mux false", &pb.Features{PortForwardMux: false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts, logins := startMockLoginPeer(t, mockLoginPeerConfig{
				features: tc.features,
				after: func(sc *SecureConn, _ *pb.LoginRequest) error {
					sc.SetRaw()
					buf := make([]byte, 128)
					for {
						n, err := sc.Read(buf)
						if n > 0 {
							if _, werr := sc.Write(buf[:n]); werr != nil {
								return werr
							}
						}
						if err != nil {
							return nil
						}
					}
				},
			})
			result, err := DialTunnel(opts, "localhost", 22, true)
			if err != nil {
				t.Fatalf("DialTunnel legacy fallback: %v", err)
			}
			if result.Legacy == nil || result.Mux != nil {
				t.Fatalf("result = %+v, want legacy only", result)
			}
			if got := result.Legacy.conn.sc.maxPacketLength(); got != maxFramePayloadLength {
				t.Fatalf("legacy cap changed to %d", got)
			}
			login := <-logins
			pf := login.GetPortForward()
			if pf == nil || !pf.GetMultiplex() || pf.GetHost() != "localhost" || pf.GetPort() != 22 {
				t.Fatalf("probe login = %+v, want multiplex true", pf)
			}
			if _, err := result.Legacy.conn.WriteRaw([]byte("legacy-raw")); err != nil {
				t.Fatalf("WriteRaw: %v", err)
			}
			buf := make([]byte, len("legacy-raw"))
			if err := readRawFull(result.Legacy.conn, buf); err != nil {
				t.Fatalf("ReadRaw: %v", err)
			}
			if string(buf) != "legacy-raw" {
				t.Fatalf("raw echo = %q", buf)
			}
			_ = result.Legacy.Close()
		})
	}
}

func TestDialTunnelRequestMuxFalseStaysLegacy(t *testing.T) {
	opts, logins := startMockLoginPeer(t, mockLoginPeerConfig{
		features: &pb.Features{PortForwardMux: true},
		after: func(sc *SecureConn, _ *pb.LoginRequest) error {
			sc.SetRaw()
			buf := make([]byte, 64)
			n, err := sc.Read(buf)
			if n > 0 {
				_, _ = sc.Write(buf[:n])
			}
			return err
		},
	})
	result, err := DialTunnel(opts, "localhost", 80, false)
	if err != nil {
		t.Fatalf("DialTunnel requestMux=false: %v", err)
	}
	if result.Legacy == nil || result.Mux != nil {
		t.Fatalf("result = %+v, want legacy", result)
	}
	login := <-logins
	if pf := login.GetPortForward(); pf == nil || pf.GetMultiplex() {
		t.Fatalf("legacy login multiplex = %+v, want false", pf)
	}
	if _, err := result.Legacy.conn.WriteRaw([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if err := readRawFull(result.Legacy.conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("raw echo = %q, %v", buf, err)
	}
	_ = result.Legacy.Close()
}

func readRawFull(conn *Conn, buf []byte) error {
	for len(buf) > 0 {
		n, err := conn.ReadRaw(buf)
		buf = buf[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrNoProgress
		}
	}
	return nil
}

func TestDialTunnelLoginErrorIsNotLegacyFallback(t *testing.T) {
	opts, _ := startMockLoginPeer(t, mockLoginPeerConfig{loginError: "No permission of IP tunneling"})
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
}

func TestSecureConnPacketCap(t *testing.T) {
	payload := bytes.Repeat([]byte{1}, MuxMaxPacket+1)
	wire := Encode(payload)

	defaultConn := NewSecureConn(&scriptedConn{data: append([]byte(nil), wire...)})
	got, err := defaultConn.ReadMessage()
	if err != nil || len(got) != len(payload) {
		t.Fatalf("default SecureConn read = %d, %v", len(got), err)
	}

	capped := NewSecureConn(&scriptedConn{data: append([]byte(nil), wire...)})
	capped.SetMaxPacketLength(MuxMaxPacket)
	if _, err := capped.ReadMessage(); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("capped read error = %v", err)
	}
	if cap(capped.readBuf) > 4096 {
		t.Fatalf("oversized header buffered %d bytes before failing", cap(capped.readBuf))
	}

	writer := NewSecureConn(&scriptedConn{})
	writer.SetMaxPacketLength(MuxMaxPacket)
	if n, err := writer.Write(payload); n != 0 || err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("capped Write = %d, %v", n, err)
	}
	if n, err := writer.Write([]byte("ok")); n != 2 || err != nil {
		t.Fatalf("Valid Write after reject = %d, %v", n, err)
	}
}

func TestMuxPartialReadsChargeFramesOnce(t *testing.T) {
	tc := newMuxTestClient(t)
	ch, _ := tc.openWithPeer("localhost", 22)
	waitCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := ch.WaitOpened(waitCtx); err != nil {
		t.Fatal(err)
	}
	const frameSize = MuxMaxFrame
	for i := 0; i < 4; i++ {
		payload := bytes.Repeat([]byte{byte(i + 1)}, frameSize)
		if err := tc.sendData(ch.ID(), payload); err != nil {
			t.Fatal(err)
		}
	}
	if msg, err := tc.nextMessage(80 * time.Millisecond); err == nil {
		t.Fatalf("unexpected update before draining: %T", msg.GetUnion())
	}
	remaining := func() int {
		ch.mu.Lock()
		defer ch.mu.Unlock()
		return ch.recv.Remaining()
	}
	if got := remaining(); got != 0 {
		t.Fatalf("remaining after four full frames = %d, want 0", got)
	}
	buf := make([]byte, 32)
	readFrame := func() {
		Pareto := frameSize / len(buf)
		for i := 0; i < Pareto; i++ {
			n, err := ch.Read(buf)
			if err != nil || n != len(buf) {
				t.Fatalf("Read(%d): %d, %v", i, n, err)
			}
			if rem := remaining(); rem < 0 || rem > MuxChannelWindow {
				t.Fatalf("remaining %d out of range after partial read", rem)
			}
		}
	}
	expectUpdate := func(want uint32) {
		msg := tc.expectChannel()
		update := msg.GetWindowUpdate()
		if update == nil || update.GetChannelId() != ch.ID() || update.GetAdd() != want {
			t.Fatalf("window update = %T %+v, want add %d", msg.GetUnion(), update, want)
		}
	}
	readFrame()
	if got := remaining(); got != 0 {
		t.Fatalf("remaining after one frame = %d, want 0 (below threshold)", got)
	}
	if msg, err := tc.nextMessage(80 * time.Millisecond); err == nil {
		t.Fatalf("unexpected update after one frame: %T", msg.GetUnion())
	}
	readFrame()
	if got := remaining(); got != MuxUpdateThreshold {
		t.Fatalf("remaining after two frames = %d, want %d", got, MuxUpdateThreshold)
	}
	expectUpdate(MuxUpdateThreshold)
	readFrame()
	if got := remaining(); got != MuxUpdateThreshold {
		t.Fatalf("remaining after three frames = %d, want %d", got, MuxUpdateThreshold)
	}
	if msg, err := tc.nextMessage(80 * time.Millisecond); err == nil {
		t.Fatalf("unexpected update after three frames: %T", msg.GetUnion())
	}
	readFrame()
	if got := remaining(); got != MuxChannelWindow {
		t.Fatalf("remaining after four frames = %d, want %d", got, MuxChannelWindow)
	}
	expectUpdate(MuxUpdateThreshold)
	if msg, err := tc.nextMessage(80 * time.Millisecond); err == nil {
		t.Fatalf("unexpected extra update: %T", msg.GetUnion())
	}
}

func TestMuxWriteCleanPeerCloseReturnsError(t *testing.T) {
	tc := newMuxTestClient(t)
	ch := tc.openChannel("localhost", 22)
	if tc.expectChannel().GetOpen() == nil {
		t.Fatal("expected Open")
	}
	if err := tc.sendChannel(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Opened{
		Opened: &pb.PortForwardOpened{ChannelId: ch.ID(), Success: true, Window: MuxInitialWindow},
	}}); err != nil {
		t.Fatal(err)
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := ch.WaitOpened(waitCtx); err != nil {
		t.Fatal(err)
	}
	payload := append(bytes.Repeat([]byte{1}, MuxInitialWindow), []byte("tail")...)
	type writeResult struct {
		n   int
		err error
	}
	done := make(chan writeResult, 1)
	go func() {
		n, err := ch.Write(payload)
		done <- writeResult{n: n, err: err}
	}()
	frame := tc.expectChannel()
	data := frame.GetData()
	if data == nil || data.GetChannelId() != ch.ID() || len(data.GetData()) != MuxInitialWindow {
		t.Fatalf("first Write frame = %T, want %d Data bytes", frame.GetUnion(), MuxInitialWindow)
	}
	select {
	case res := <-done:
		t.Fatalf("Write completed before peer Close: %+v", res)
	case <-time.After(40 * time.Millisecond):
	}
	if err := tc.sendClose(ch.ID()); err != nil {
		t.Fatal(err)
	}
	select {
	case res := <-done:
		if res.err == nil {
			t.Fatal("Write blocked on credit returned nil error after clean peer Close")
		}
		if res.n != MuxInitialWindow {
			t.Fatalf("Write returned %d bytes, want partial %d", res.n, MuxInitialWindow)
		}
		if !strings.Contains(res.err.Error(), "closed") {
			t.Fatalf("Write error = %v", res.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Write did not wake after peer Close")
	}
}

type muxLateDataLocal struct {
	started   chan struct{}
	release   chan struct{}
	startOnce sync.Once
}

func (l *muxLateDataLocal) Read(p []byte) (int, error) {
	l.startOnce.Do(func() { close(l.started) })
	<-l.release
	return copy(p, "late"), nil
}

func (l *muxLateDataLocal) Write(p []byte) (int, error) { return len(p), nil }
func (l *muxLateDataLocal) Close() error                { return nil }

func TestMuxPipeLateLocalDataRacingCleanPeerClose(t *testing.T) {
	tc := newMuxTestClient(t)
	ch, _ := tc.openWithPeer("localhost", 22)
	waitCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := ch.WaitOpened(waitCtx); err != nil {
		t.Fatal(err)
	}
	local := &muxLateDataLocal{started: make(chan struct{}), release: make(chan struct{})}
	pipeDone := make(chan error, 1)
	go func() { pipeDone <- ch.Pipe(local) }()
	select {
	case <-local.started:
	case <-time.After(time.Second):
		t.Fatal("local Read did not start")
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
	close(local.release)
	select {
	case err := <-pipeDone:
		if err != nil {
			t.Fatalf("Pipe returned spurious error after clean peer Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Pipe did not finish after late local data")
	}
}

func TestMuxTestDelayEchoOversizedDroppedAndBoundedQueue(t *testing.T) {
	t.Run("oversized dropped, small kept", func(t *testing.T) {
		tc := newMuxTestClient(t)
		unknown := protowire.AppendTag(nil, 100, protowire.BytesType)
		unknown = protowire.AppendBytes(unknown, bytes.Repeat([]byte{'x'}, muxMaxTestDelaySize+64))
		big := &pb.TestDelay{Time: 7, FromClient: false}
		big.ProtoReflect().SetUnknown(unknown)
		if proto.Size(big) <= muxMaxTestDelaySize {
			t.Fatalf("big TestDelay size = %d, want > %d", proto.Size(big), muxMaxTestDelaySize)
		}
		if err := tc.sendMessage(&pb.Message{Union: &pb.Message_TestDelay{TestDelay: big}}); err != nil {
			t.Fatal(err)
		}
		tc.expectNoChannelFrame(100 * time.Millisecond)
		small := &pb.TestDelay{Time: 42, FromClient: false, LastDelay: 3, TargetBitrate: 5}
		if err := tc.sendMessage(&pb.Message{Union: &pb.Message_TestDelay{TestDelay: small}}); err != nil {
			t.Fatal(err)
		}
		echo := tc.expectMessage(2 * time.Second).GetTestDelay()
		if echo == nil || !proto.Equal(small, echo) {
			t.Fatalf("small TestDelay echo = %+v, want %+v", echo, small)
		}
	})

	t.Run("bounded echo queue does not stall reads", func(t *testing.T) {
		clientRaw, peerRaw := net.Pipe()
		var key [32]byte
		for i := range key {
			key[i] = byte(i + 11)
		}
		clientSC := NewSecureConn(clientRaw)
		peerSC := NewSecureConn(peerRaw)
		clientSC.SetKey(key)
		peerSC.SetKey(key)
		clientSC.SetMaxPacketLength(MuxMaxPacket)
		conn := &Conn{sc: clientSC, opts: DialOpts{Context: context.Background()}}
		mux := newMuxTunnel(conn)
		t.Cleanup(func() {
			_ = mux.Close()
			_ = peerSC.Close()
		})
		waitDone := make(chan error, 1)
		go func() { waitDone <- mux.Wait() }()
		data, err := proto.Marshal(&pb.Message{Union: &pb.Message_TestDelay{TestDelay: &pb.TestDelay{Time: 1}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := peerRaw.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < muxControlQueueSize+40; i++ {
			if _, err := peerSC.Write(data); err != nil {
				t.Fatalf("peer write %d stalled: %v", i, err)
			}
		}
		if got := int(mux.echoPending.Load()); got > muxMaxQueuedEchoes {
			t.Fatalf("echoPending = %d, want <= %d", got, muxMaxQueuedEchoes)
		}
		if got := len(mux.controlQ); got > muxMaxQueuedEchoes {
			t.Fatalf("controlQ length = %d, want <= %d", got, muxMaxQueuedEchoes)
		}
		closeData, err := proto.Marshal(&pb.Message{Union: &pb.Message_Misc{Misc: &pb.Misc{
			Union: &pb.Misc_CloseReason{CloseReason: "echo-queue-close"},
		}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := peerRaw.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := peerSC.Write(closeData); err != nil {
			t.Fatalf("read loop stalled on echo queue: %v", err)
		}
		select {
		case err := <-waitDone:
			if err == nil || !strings.Contains(err.Error(), "echo-queue-close") {
				t.Fatalf("Wait error = %v, want close reason", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("tunnel did not process CloseReason while writer stalled")
		}
	})
}

func TestMuxIdleKeepaliveKeepsRespondingPeerAliveAndDeadPeerTimesOut(t *testing.T) {
	t.Run("responding mock stays alive", func(t *testing.T) {
		oldTimeout, oldKeep := muxReadTimeout, muxKeepaliveInterval
		muxReadTimeout = 120 * time.Millisecond
		muxKeepaliveInterval = 40 * time.Millisecond
		keepalives := make(chan *pb.TestDelay, 8)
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
					td := msg.GetTestDelay()
					if td == nil || !td.GetFromClient() {
						continue
					}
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
			muxReadTimeout = oldTimeout
			muxKeepaliveInterval = oldKeep
		}()
		select {
		case td := <-keepalives:
			if !td.GetFromClient() {
				t.Fatalf("keepalive FromClient = false, want true")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("client did not send idle keepalive")
		}
		select {
		case <-result.Mux.Done():
			t.Fatalf("idle tunnel with responding mock died: %v", result.Mux.Err())
		case <-time.After(4 * 120 * time.Millisecond):
		}
	})

	t.Run("dead mock times out", func(t *testing.T) {
		oldTimeout, oldKeep := muxReadTimeout, muxKeepaliveInterval
		muxReadTimeout = 100 * time.Millisecond
		muxKeepaliveInterval = 30 * time.Millisecond
		opts, _ := startMockLoginPeer(t, mockLoginPeerConfig{
			features: &pb.Features{PortForwardMux: true},
			after: func(sc *SecureConn, _ *pb.LoginRequest) error {
				for {
					if _, err := sc.ReadMessage(); err != nil {
						return nil
					}
				}
			},
		})
		result, err := DialTunnel(opts, "localhost", 22, true)
		if err != nil {
			muxReadTimeout = oldTimeout
			muxKeepaliveInterval = oldKeep
			t.Fatalf("DialTunnel: %v", err)
		}
		if result.Mux == nil {
			muxReadTimeout = oldTimeout
			muxKeepaliveInterval = oldKeep
			t.Fatal("DialTunnel returned no mux")
		}
		done := make(chan error, 1)
		go func() { done <- result.Mux.Wait() }()
		select {
		case err := <-done:
			muxReadTimeout = oldTimeout
			muxKeepaliveInterval = oldKeep
			if err == nil {
				t.Fatal("dead mock did not fail tunnel")
			}
			if !strings.Contains(err.Error(), "timeout") && !strings.Contains(err.Error(), "deadline") {
				t.Fatalf("dead mock error = %v, want timeout", err)
			}
		case <-time.After(2 * time.Second):
			_ = result.Mux.Close()
			muxReadTimeout = oldTimeout
			muxKeepaliveInterval = oldKeep
			t.Fatal("dead mock tunnel did not time out")
		}
	})
}
