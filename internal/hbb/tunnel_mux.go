package hbb

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

const (
	MuxInitialWindow    = 64 << 10
	MuxChannelWindow    = 256 << 10
	MuxMinFrameCharge   = 64
	MuxMaxFrame         = 64 << 10
	MuxMaxPacket        = 2 * MuxMaxFrame
	MuxUpdateThreshold  = MuxChannelWindow / 2
	MuxMaxChannels      = 256
	MuxDataQueueFrames  = 128
	MuxMaxSendCredit    = MuxChannelWindow
	muxControlQueueSize = 256
	muxMaxPeerTextBytes = 512
	muxMaxTestDelaySize = 512
	muxMaxQueuedEchoes  = 16
)

var (
	muxReadTimeout       = 18 * time.Second
	muxWriteTimeout      = 10 * time.Second
	muxKeepaliveInterval = 10 * time.Second
)

var (
	errMuxSendStopped     = errors.New("hbb: port forward send stopped")
	errMuxChannelComplete = errors.New("hbb: port forward channel complete")
	errMuxChannelClosed   = errors.New("hbb: port forward channel closed")
)

// MuxOpenError is a peer refusal returned in PortForwardOpened{success:false}.
type MuxOpenError struct {
	Message string
}

func (e *MuxOpenError) Error() string {
	if e.Message == "" {
		return "hbb: port forward channel refused"
	}
	return e.Message
}

// MuxWindowViolationError means a peer sent data beyond a channel receive window.
type MuxWindowViolationError struct {
	ChannelID int32
}

func (e *MuxWindowViolationError) Error() string {
	return fmt.Sprintf("hbb: port forward channel %d exceeded receive window", e.ChannelID)
}

// MuxClosedError wraps a tunnel-level failure that ended a channel.
type MuxClosedError struct {
	Err error
}

func (e *MuxClosedError) Error() string {
	if e.Err == nil {
		return "hbb: port forward tunnel closed"
	}
	return e.Err.Error()
}

func (e *MuxClosedError) Unwrap() error { return e.Err }

// DialTunnelResult holds the negotiated tunnel form.
type DialTunnelResult struct {
	Mux    *MuxTunnel
	Legacy *Tunnel
}

// DialTunnel logs in as a port-forward connection and returns either a
// multiplexed tunnel or a legacy raw tunnel on the same connection.
func DialTunnel(opts DialOpts, host string, port int32, requestMux bool) (*DialTunnelResult, error) {
	opts.ConnType = pb.ConnType_PORT_FORWARD
	c, err := Connect(opts)
	if err != nil {
		return nil, err
	}
	pi, err := c.Login(LoginTunnel, LoginSpec{Host: host, Port: port, Multiplex: requestMux})
	if err != nil {
		c.Close()
		return nil, err
	}
	if requestMux && pi.GetFeatures().GetPortForwardMux() {
		c.sc.SetMaxPacketLength(MuxMaxPacket)
		return &DialTunnelResult{Mux: newMuxTunnel(c)}, nil
	}
	c.SetRaw()
	return &DialTunnelResult{Legacy: &Tunnel{conn: c}}, nil
}

func effectiveWindow(window uint32) int {
	if window < MuxInitialWindow {
		return MuxInitialWindow
	}
	maxInt := uint64(^uint(0) >> 1)
	if uint64(window) > maxInt {
		return int(maxInt)
	}
	return int(window)
}

func muxCharge(n int) int {
	if n < MuxMinFrameCharge {
		return MuxMinFrameCharge
	}
	return n
}

// RecvWindow accounts for bytes a peer may send before draining produces a
// WindowUpdate. Callers serialize access.
type RecvWindow struct {
	granted            uint32
	remaining          int
	threshold          int
	drainedSinceUpdate int64
}

func muxUpdateThresholdForWindow(window int) int {
	threshold := window / 2
	if threshold < MuxMinFrameCharge {
		threshold = MuxMinFrameCharge
	}
	if threshold > MuxUpdateThreshold {
		threshold = MuxUpdateThreshold
	}
	return threshold
}

func NewRecvWindow(window uint32) *RecvWindow {
	granted := window
	if granted < MuxInitialWindow {
		granted = MuxInitialWindow
	}
	effective := effectiveWindow(granted)
	return &RecvWindow{
		granted:   granted,
		remaining: effective,
		threshold: muxUpdateThresholdForWindow(effective),
	}
}

func (r *RecvWindow) Remaining() int { return r.remaining }

// Threshold is the drained-byte threshold that triggers a WindowUpdate. It is
// half the effective receive window, bounded by the standard window threshold.
func (r *RecvWindow) Threshold() int { return r.threshold }

func (r *RecvWindow) Accept(n int) bool {
	c := muxCharge(n)
	if c > r.remaining {
		return false
	}
	r.remaining -= c
	return true
}

// Drained accumulates consumed bytes and returns a WindowUpdate amount once
// enough have been released to be worth a frame.
func (r *RecvWindow) Drained(n int) (uint32, bool) {
	return r.DrainedCharge(muxCharge(n))
}

// DrainedCharge releases the already-charged cost of one accepted frame.
func (r *RecvWindow) DrainedCharge(charge int) (uint32, bool) {
	if charge < 0 {
		charge = 0
	}
	var sum int64
	if int64(charge) > math.MaxInt64-r.drainedSinceUpdate {
		sum = math.MaxInt64
	} else {
		sum = r.drainedSinceUpdate + int64(charge)
	}
	threshold := r.threshold
	if threshold <= 0 {
		threshold = MuxUpdateThreshold
	}
	if sum < int64(threshold) {
		r.drainedSinceUpdate = sum
		return 0, false
	}
	r.drainedSinceUpdate = 0
	add := uint32(math.MaxUint32)
	if sum < int64(math.MaxUint32) {
		add = uint32(sum)
	}
	r.Grant(add)
	return add, true
}

// Grant restores receive allowance, saturating at uint32 max rather than at the
// configured window: a peer may increase our receive window with a larger grant.
func (r *RecvWindow) Grant(n uint32) {
	if n == 0 {
		return
	}
	if r.remaining < 0 {
		r.remaining = 0
	}
	maxInt := uint64(^uint(0) >> 1)
	limit := uint64(math.MaxUint32)
	if maxInt < limit {
		limit = maxInt
	}
	sum := uint64(r.remaining) + uint64(n)
	if sum > limit {
		r.remaining = int(limit)
		return
	}
	r.remaining = int(sum)
}

// SendCredit is the sender-side credit for one channel. It blocks sends until
// at least MIN_FRAME_CHARGE is available.
type SendCredit struct {
	mu     sync.Mutex
	credit int
	raised bool
	wait   chan struct{}
}

func NewSendCredit(initial int) *SendCredit {
	if initial < 0 {
		initial = 0
	}
	if initial > MuxMaxSendCredit {
		initial = MuxMaxSendCredit
	}
	return &SendCredit{credit: initial, wait: make(chan struct{})}
}

func (c *SendCredit) signalLocked() {
	close(c.wait)
	c.wait = make(chan struct{})
}

func (c *SendCredit) Available() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.credit
}

func (c *SendCredit) addLocked(n int) {
	if n <= 0 {
		return
	}
	next := MuxMaxSendCredit
	if n <= MuxMaxSendCredit && c.credit <= MuxMaxSendCredit-n {
		next = c.credit + n
	}
	if next != c.credit {
		c.credit = next
		c.signalLocked()
	}
}

func (c *SendCredit) Add(n uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n == 0 {
		return
	}
	if int64(c.credit)+int64(n) >= int64(MuxMaxSendCredit) {
		if c.credit != MuxMaxSendCredit {
			c.credit = MuxMaxSendCredit
			c.signalLocked()
		}
		return
	}
	c.credit += int(n)
	c.signalLocked()
}

func (c *SendCredit) Refund(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.addLocked(n)
}

// RaiseOnce applies the one-time Opened window increase.
func (c *SendCredit) RaiseOnce(window uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.raised {
		return
	}
	c.raised = true
	delta := effectiveWindow(window) - MuxInitialWindow
	if delta > 0 {
		c.addLocked(delta)
	}
}

func (c *SendCredit) Take(maxFrame int, done <-chan struct{}) (int, error) {
	for {
		c.mu.Lock()
		if c.credit >= MuxMinFrameCharge {
			select {
			case <-done:
				c.mu.Unlock()
				return 0, errMuxSendStopped
			default:
			}
			allow := c.credit
			if allow > maxFrame {
				allow = maxFrame
			}
			c.credit -= allow
			c.mu.Unlock()
			return allow, nil
		}
		wait := c.wait
		c.mu.Unlock()
		select {
		case <-wait:
		case <-done:
			return 0, errMuxSendStopped
		}
	}
}

func (c *Conn) muxPeerText(text string) string {
	text = strings.TrimSpace(c.PeerText(text))
	if len(text) <= muxMaxPeerTextBytes {
		return text
	}
	text = text[:muxMaxPeerTextBytes]
	for len(text) > 0 && !utf8.ValidString(text) {
		text = text[:len(text)-1]
	}
	return strings.TrimSpace(text)
}

type muxOutbound struct {
	kind    muxFrameKind
	channel *MuxChannel
	msg     *pb.Message
	echo    bool
}

type muxFrameKind int

const (
	muxFrameControl muxFrameKind = iota
	muxFrameOpen
	muxFrameData
	muxFrameClose
)

type MuxTunnel struct {
	conn        *Conn
	dataQ       chan muxOutbound
	controlQ    chan muxOutbound
	done        chan struct{}
	failOnce    sync.Once
	wg          sync.WaitGroup
	writeMu     sync.Mutex
	stopping    atomic.Bool
	mu          sync.Mutex
	err         error
	channels    map[int32]*MuxChannel
	nextID      int32
	echoPending atomic.Int32
	lastInbound atomic.Int64
	readTimeout time.Duration
	keepalive   time.Duration
}

func newMuxTunnel(c *Conn) *MuxTunnel {
	m := &MuxTunnel{
		conn:        c,
		dataQ:       make(chan muxOutbound, MuxDataQueueFrames),
		controlQ:    make(chan muxOutbound, muxControlQueueSize),
		done:        make(chan struct{}),
		channels:    make(map[int32]*MuxChannel),
		nextID:      1,
		readTimeout: muxReadTimeout,
		keepalive:   muxKeepaliveInterval,
	}
	m.lastInbound.Store(time.Now().UnixNano())
	m.wg.Add(3)
	go m.readLoop()
	go m.writeLoop()
	go m.keepaliveLoop()
	return m
}

func (m *MuxTunnel) Done() <-chan struct{} {
	return m.done
}

func (m *MuxTunnel) Err() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.err
}

func (m *MuxTunnel) closedError() error {
	m.mu.Lock()
	err := m.err
	m.mu.Unlock()
	if err == nil {
		return &MuxClosedError{}
	}
	return &MuxClosedError{Err: err}
}

func (m *MuxTunnel) Close() error {
	m.fail(errors.New("hbb: port forward tunnel closed"))
	return nil
}

func (m *MuxTunnel) Wait() error {
	<-m.done
	m.wg.Wait()
	return m.Err()
}

func (m *MuxTunnel) fail(err error) {
	if err == nil {
		err = errors.New("hbb: port forward tunnel failed")
	}
	m.failOnce.Do(func() {
		m.mu.Lock()
		m.err = err
		channels := make([]*MuxChannel, 0, len(m.channels))
		for _, ch := range m.channels {
			channels = append(channels, ch)
		}
		m.channels = make(map[int32]*MuxChannel)
		m.mu.Unlock()

		// Stop new writes before signalling done; close the transport to
		// interrupt an in-flight send, then wait for it while holding writeMu
		// so close(done) cannot race with one last frame.
		m.stopping.Store(true)
		if m.conn != nil {
			_ = m.conn.Close()
		}
		m.writeMu.Lock()
		close(m.done)
		m.writeMu.Unlock()
		for _, ch := range channels {
			ch.terminateTunnel(err)
		}
	})
}

func (m *MuxTunnel) lookupChannel(id int32) *MuxChannel {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.channels[id]
}

func (m *MuxTunnel) removeChannel(ch *MuxChannel) {
	m.mu.Lock()
	if m.channels[ch.id] == ch {
		delete(m.channels, ch.id)
	}
	m.mu.Unlock()
}

func (m *MuxTunnel) enqueueData(item muxOutbound) error {
	select {
	case <-m.done:
		return m.closedError()
	default:
	}
	select {
	case m.dataQ <- item:
		return nil
	case <-m.done:
		return m.closedError()
	}
}

func (m *MuxTunnel) enqueueControl(msg *pb.Message) error {
	select {
	case <-m.done:
		return m.closedError()
	default:
	}
	select {
	case m.controlQ <- muxOutbound{kind: muxFrameControl, msg: msg}:
		return nil
	case <-m.done:
		return m.closedError()
	}
}

func (m *MuxTunnel) enqueueEcho(msg *pb.Message) {
	select {
	case <-m.done:
		return
	default:
	}
	if m.echoPending.Add(1) > muxMaxQueuedEchoes {
		m.echoPending.Add(-1)
		return
	}
	select {
	case m.controlQ <- muxOutbound{kind: muxFrameControl, msg: msg, echo: true}:
	case <-m.done:
		m.echoPending.Add(-1)
	default:
		m.echoPending.Add(-1)
	}
}

func (m *MuxTunnel) Open(ctx context.Context, host string, port int32) (*MuxChannel, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case <-m.done:
		return nil, m.closedError()
	default:
	}
	m.mu.Lock()
	if m.err != nil {
		err := m.err
		m.mu.Unlock()
		return nil, &MuxClosedError{Err: err}
	}
	if len(m.channels) >= MuxMaxChannels {
		m.mu.Unlock()
		return nil, errors.New("hbb: too many port forward channels")
	}
	var id int32
	for attempts := 0; attempts <= MuxMaxChannels; attempts++ {
		candidate := m.nextID
		m.nextID++
		if _, live := m.channels[candidate]; !live {
			id = candidate
			break
		}
	}
	ch := newMuxChannel(m, id)
	m.channels[id] = ch
	m.mu.Unlock()

	msg := muxMessage(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Open{
		Open: &pb.PortForwardOpen{ChannelId: id, Host: host, Port: port, Window: MuxChannelWindow},
	}})
	item := muxOutbound{kind: muxFrameOpen, channel: ch, msg: msg}
	select {
	case m.dataQ <- item:
		select {
		case <-m.done:
			ch.abortOpen(m.Err())
			return nil, m.closedError()
		default:
			return ch, nil
		}
	case <-m.done:
		ch.abortOpen(m.Err())
		return nil, m.closedError()
	case <-ctx.Done():
		ch.abortOpen(ctx.Err())
		return nil, ctx.Err()
	}
}

func (ch *MuxChannel) abortOpen(err error) {
	ch.frameMu.Lock()
	ch.mu.Lock()
	ch.terminateLocked(termTunnelClosed, err, true)
	ch.mu.Unlock()
	ch.frameMu.Unlock()
	ch.tunnel.removeChannel(ch)
}

func muxMessage(channel *pb.PortForwardChannel) *pb.Message {
	return &pb.Message{Union: &pb.Message_PortForwardChannel{PortForwardChannel: channel}}
}

func (m *MuxTunnel) writeLoop() {
	defer m.wg.Done()
	controlBurst := 0
	for {
		var item muxOutbound
		if controlBurst >= 16 {
			select {
			case item = <-m.dataQ:
				controlBurst = 0
			default:
				select {
				case <-m.done:
					return
				case item = <-m.dataQ:
					controlBurst = 0
				case item = <-m.controlQ:
					controlBurst++
				}
			}
		} else {
			select {
			case <-m.done:
				return
			case item = <-m.dataQ:
				controlBurst = 0
			case item = <-m.controlQ:
				controlBurst++
			}
		}
		if item.echo {
			m.echoPending.Add(-1)
		}
		var err error
		if ch := item.channel; ch != nil && (item.kind == muxFrameData || item.kind == muxFrameOpen) {
			// frameMu only covers the final drop check and write, never a
			// blocking queue send, so producers cannot deadlock the writer.
			ch.frameMu.Lock()
			if ch.shouldDropQueued() {
				ch.frameMu.Unlock()
				continue
			}
			err = m.sendMessage(item.msg)
			ch.frameMu.Unlock()
		} else {
			err = m.sendMessage(item.msg)
		}
		if err != nil {
			if errors.Is(err, errMuxSendStopped) {
				return
			}
			m.fail(err)
			return
		}
	}
}

func (m *MuxTunnel) noteInbound() {
	m.lastInbound.Store(time.Now().UnixNano())
}

func (m *MuxTunnel) keepaliveLoop() {
	defer m.wg.Done()
	interval := m.keepalive
	if interval <= 0 {
		return
	}
	tick := interval / 2
	if tick <= 0 {
		tick = time.Millisecond
	}
	timer := time.NewTimer(tick)
	defer timer.Stop()
	var lastKeepalive time.Time
	for {
		select {
		case <-m.done:
			return
		case <-timer.C:
			lastInbound := time.Unix(0, m.lastInbound.Load())
			now := time.Now()
			if now.Sub(lastInbound) >= interval && (lastKeepalive.IsZero() || now.Sub(lastKeepalive) >= interval) {
				msg := &pb.Message{Union: &pb.Message_TestDelay{TestDelay: &pb.TestDelay{
					Time:       now.UnixMilli(),
					FromClient: true,
				}}}
				select {
				case <-m.done:
					return
				default:
				}
				select {
				case m.controlQ <- muxOutbound{kind: muxFrameControl, msg: msg}:
					lastKeepalive = now
				case <-m.done:
					return
				default:
				}
			}
			timer.Reset(tick)
		}
	}
}

func (m *MuxTunnel) sendMessage(msg *pb.Message) error {
	if m.stopping.Load() {
		return errMuxSendStopped
	}
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	if m.stopping.Load() {
		return errMuxSendStopped
	}
	if err := m.conn.sc.SetWriteDeadline(time.Now().Add(muxWriteTimeout)); err != nil {
		return fmt.Errorf("hbb: mux write deadline: %w", err)
	}
	if err := m.conn.Send(msg); err != nil {
		if m.stopping.Load() {
			return errMuxSendStopped
		}
		return fmt.Errorf("hbb: mux send: %w", err)
	}
	return nil
}

func (m *MuxTunnel) readLoop() {
	defer m.wg.Done()
	for {
		if err := m.conn.sc.SetReadDeadline(time.Now().Add(m.readTimeout)); err != nil {
			m.fail(fmt.Errorf("hbb: mux read deadline: %w", err))
			return
		}
		raw, err := m.conn.sc.ReadMessage()
		if err != nil {
			if ctxErr := m.conn.context().Err(); ctxErr != nil {
				err = ctxErr
			}
			m.fail(fmt.Errorf("hbb: mux read: %w", err))
			return
		}
		m.noteInbound()
		msg := &pb.Message{}
		if err := decodePeerMessage(raw, msg); err != nil {
			debugf("hbb debug: mux skipping malformed message: %v\n", err)
			continue
		}
		m.handleMessage(msg)
	}
}

func (m *MuxTunnel) handleMessage(msg *pb.Message) {
	if pfc := msg.GetPortForwardChannel(); pfc != nil {
		m.handleChannelMessage(pfc)
		return
	}
	if td := msg.GetTestDelay(); td != nil {
		if !td.GetFromClient() {
			if size := proto.Size(td); size <= muxMaxTestDelaySize {
				echo := proto.Clone(td).(*pb.TestDelay)
				m.enqueueEcho(&pb.Message{Union: &pb.Message_TestDelay{TestDelay: echo}})
			} else {
				debugf("hbb debug: mux ignoring oversized TestDelay (%d bytes)\n", size)
			}
		}
		return
	}
	if misc := msg.GetMisc(); misc != nil {
		if u, ok := misc.GetUnion().(*pb.Misc_CloseReason); ok {
			text := m.conn.muxPeerText(u.CloseReason)
			if text == "" {
				text = "remote gave no printable reason"
			}
			m.fail(errors.New("hbb: port forward closed by peer: " + text))
		}
	}
}

func (m *MuxTunnel) handleChannelMessage(pfc *pb.PortForwardChannel) {
	switch u := pfc.GetUnion().(type) {
	case *pb.PortForwardChannel_Open:
		debugf("hbb debug: mux ignoring server Open frame\n")
	case *pb.PortForwardChannel_Opened:
		op := u.Opened
		ch := m.lookupChannel(op.GetChannelId())
		if ch == nil {
			debugf("hbb debug: mux ignoring Opened for unknown channel %d\n", op.GetChannelId())
			return
		}
		ch.handleOpened(op)
	case *pb.PortForwardChannel_Data:
		data := u.Data
		ch := m.lookupChannel(data.GetChannelId())
		if ch == nil {
			debugf("hbb debug: mux ignoring Data for unknown channel %d\n", data.GetChannelId())
			return
		}
		if !ch.deliver(data.GetData()) {
			ch.violate()
		}
	case *pb.PortForwardChannel_Close:
		closeFrame := u.Close
		ch := m.lookupChannel(closeFrame.GetChannelId())
		if ch == nil {
			debugf("hbb debug: mux ignoring Close for unknown channel %d\n", closeFrame.GetChannelId())
			return
		}
		ch.handlePeerClose()
	case *pb.PortForwardChannel_WindowUpdate:
		update := u.WindowUpdate
		ch := m.lookupChannel(update.GetChannelId())
		if ch == nil {
			debugf("hbb debug: mux ignoring WindowUpdate for unknown channel %d\n", update.GetChannelId())
			return
		}
		ch.handleWindowUpdate(update.GetAdd())
	default:
	}
}

type muxTermKind int

const (
	termNone muxTermKind = iota
	termLocalEOF
	termLocalErr
	termPeerClose
	termRefused
	termViolation
	termTunnelClosed
)

type muxChunk struct {
	data   []byte
	charge int
}

type MuxChannel struct {
	tunnel *MuxTunnel
	id     int32
	credit *SendCredit

	mu            sync.Mutex
	outMu         sync.Mutex // serializes producer enqueues and Close ordering; never taken by writeLoop
	frameMu       sync.Mutex // linearizes writeLoop drop-check+send with cancellation/drop marking
	recv          *RecvWindow
	inbound       []muxChunk
	inboundHead   int
	wait          chan struct{}
	opened        bool
	openedErr     error
	openedCh      chan struct{}
	openedClosed  bool
	terminated    bool
	termKind      muxTermKind
	termErr       error
	done          chan struct{}
	dropQueued    bool
	closeSent     bool
	pipeCancelErr error
	pending       *muxChunk
}

func newMuxChannel(tunnel *MuxTunnel, id int32) *MuxChannel {
	return &MuxChannel{
		tunnel:   tunnel,
		id:       id,
		credit:   NewSendCredit(MuxInitialWindow),
		recv:     NewRecvWindow(MuxChannelWindow),
		wait:     make(chan struct{}),
		openedCh: make(chan struct{}),
		done:     make(chan struct{}),
	}
}

func (ch *MuxChannel) ID() int32 { return ch.id }

func (ch *MuxChannel) shouldDropQueued() bool {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	return ch.dropQueued || ch.pipeCancelErr != nil
}

func (ch *MuxChannel) markPipeCancel(err error) {
	if err == nil {
		return
	}
	ch.frameMu.Lock()
	ch.mu.Lock()
	if ch.pipeCancelErr == nil {
		ch.pipeCancelErr = err
	}
	ch.mu.Unlock()
	ch.frameMu.Unlock()
}

func (ch *MuxChannel) signalLocked() {
	close(ch.wait)
	ch.wait = make(chan struct{})
}

func (ch *MuxChannel) setOpenedLocked(err error) {
	if ch.openedClosed {
		return
	}
	ch.openedClosed = true
	ch.openedErr = err
	close(ch.openedCh)
}

func (ch *MuxChannel) terminateLocked(kind muxTermKind, err error, drop bool) bool {
	if ch.terminated {
		return false
	}
	ch.terminated = true
	ch.termKind = kind
	ch.termErr = err
	if drop {
		ch.dropQueued = true
	}
	if kind != termPeerClose {
		ch.inbound = nil
		ch.inboundHead = 0
		ch.pending = nil
	}
	close(ch.done)
	ch.signalLocked()
	if kind == termLocalEOF || kind == termPeerClose {
		ch.setOpenedLocked(errors.New("hbb: port forward channel closed before open"))
	} else {
		ch.setOpenedLocked(err)
	}
	return true
}

func (ch *MuxChannel) handleOpened(op *pb.PortForwardOpened) {
	if op.GetSuccess() {
		ch.mu.Lock()
		if ch.terminated || ch.opened {
			ch.mu.Unlock()
			return
		}
		ch.opened = true
		ch.setOpenedLocked(nil)
		ch.mu.Unlock()
		ch.credit.RaiseOnce(op.GetWindow())
		return
	}
	message := ch.tunnel.conn.muxPeerText(op.GetMessage())
	refusal := &MuxOpenError{Message: message}
	ch.frameMu.Lock()
	ch.mu.Lock()
	if ch.terminated {
		ch.mu.Unlock()
		ch.frameMu.Unlock()
		return
	}
	ch.terminateLocked(termRefused, refusal, true)
	ch.mu.Unlock()
	ch.frameMu.Unlock()
	ch.tunnel.removeChannel(ch)
}

func (ch *MuxChannel) terminateTunnel(err error) {
	ch.frameMu.Lock()
	ch.mu.Lock()
	ch.terminateLocked(termTunnelClosed, err, true)
	ch.mu.Unlock()
	ch.frameMu.Unlock()
}

func (ch *MuxChannel) handlePeerClose() {
	ch.frameMu.Lock()
	ch.mu.Lock()
	changed := ch.terminateLocked(termPeerClose, nil, true)
	ch.mu.Unlock()
	ch.frameMu.Unlock()
	if changed {
		ch.tunnel.removeChannel(ch)
	}
}

func (ch *MuxChannel) terminateLocal(cause error) bool {
	return ch.terminateLocalMode(cause, true, false)
}

func (ch *MuxChannel) terminateLocalQuiet(cause error) bool {
	return ch.terminateLocalMode(cause, false, false)
}

func (ch *MuxChannel) terminateLocalDrop(cause error) bool {
	return ch.terminateLocalMode(cause, true, true)
}

func (ch *MuxChannel) terminateLocalMode(cause error, notifyPeer, dropQueued bool) bool {
	if !dropQueued {
		// Keep Close behind Data already accepted by a concurrent producer.
		// Dropping paths skip outMu so cancellation cannot wait on a producer
		// blocked in enqueueData.
		ch.outMu.Lock()
		defer ch.outMu.Unlock()
	}
	ch.frameMu.Lock()
	ch.mu.Lock()
	if ch.pipeCancelErr != nil {
		cause = ch.pipeCancelErr
		dropQueued = true
	}
	kind := termLocalEOF
	if cause != nil {
		kind = termLocalErr
	}
	if !ch.terminateLocked(kind, cause, dropQueued) {
		ch.mu.Unlock()
		ch.frameMu.Unlock()
		return false
	}
	sendClose := notifyPeer && !ch.closeSent
	ch.closeSent = true
	ch.mu.Unlock()
	ch.frameMu.Unlock()
	if sendClose {
		_ = ch.tunnel.enqueueData(muxOutbound{
			kind:    muxFrameClose,
			channel: ch,
			msg: muxMessage(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Close{
				Close: &pb.PortForwardClose{ChannelId: ch.id},
			}}),
		})
	}
	ch.tunnel.removeChannel(ch)
	return true
}

func (ch *MuxChannel) violate() {
	ch.frameMu.Lock()
	ch.mu.Lock()
	if ch.terminated {
		ch.mu.Unlock()
		ch.frameMu.Unlock()
		return
	}
	verr := &MuxWindowViolationError{ChannelID: ch.id}
	changed := ch.terminateLocked(termViolation, verr, true)
	sendClose := changed && !ch.closeSent
	if sendClose {
		ch.closeSent = true
	}
	ch.mu.Unlock()
	ch.frameMu.Unlock()
	if !changed {
		return
	}
	ch.tunnel.removeChannel(ch)
	if sendClose {
		_ = ch.tunnel.enqueueData(muxOutbound{
			kind:    muxFrameClose,
			channel: ch,
			msg: muxMessage(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Close{
				Close: &pb.PortForwardClose{ChannelId: ch.id},
			}}),
		})
	}
}

func (ch *MuxChannel) deliver(data []byte) bool {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if ch.terminated {
		return true
	}
	if !ch.recv.Accept(len(data)) {
		return false
	}
	payload := append([]byte(nil), data...)
	ch.inbound = append(ch.inbound, muxChunk{data: payload, charge: muxCharge(len(data))})
	ch.signalLocked()
	return true
}

func (ch *MuxChannel) handleWindowUpdate(add uint32) {
	ch.mu.Lock()
	terminated := ch.terminated
	ch.mu.Unlock()
	if terminated {
		return
	}
	ch.credit.Add(add)
}

func (ch *MuxChannel) drainAccountingCharge(charge int) {
	ch.mu.Lock()
	if ch.terminated {
		ch.mu.Unlock()
		return
	}
	add, ok := ch.recv.DrainedCharge(charge)
	ch.mu.Unlock()
	if ok && add > 0 {
		_ = ch.tunnel.enqueueControl(muxMessage(&pb.PortForwardChannel{
			Union: &pb.PortForwardChannel_WindowUpdate{
				WindowUpdate: &pb.PortForwardWindowUpdate{ChannelId: ch.id, Add: add},
			},
		}))
	}
}

func (ch *MuxChannel) pipelineErrorLocked() error {
	switch ch.termKind {
	case termLocalEOF, termPeerClose:
		return errMuxChannelComplete
	case termLocalErr:
		if ch.termErr != nil {
			return ch.termErr
		}
		return errors.New("hbb: port forward local channel failed")
	case termRefused:
		if ch.termErr != nil {
			return ch.termErr
		}
		return &MuxOpenError{}
	case termViolation:
		if ch.termErr != nil {
			return ch.termErr
		}
		return &MuxWindowViolationError{ChannelID: ch.id}
	case termTunnelClosed:
		return &MuxClosedError{Err: ch.termErr}
	default:
		return errors.New("hbb: port forward channel closed")
	}
}

func (ch *MuxChannel) pipeTerminalError() error {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if !ch.terminated {
		return errMuxChannelClosed
	}
	err := ch.pipelineErrorLocked()
	if errors.Is(err, errMuxChannelComplete) {
		return nil
	}
	return err
}

func (ch *MuxChannel) writeTerminalError() error {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if !ch.terminated {
		return errMuxChannelClosed
	}
	err := ch.pipelineErrorLocked()
	if errors.Is(err, errMuxChannelComplete) {
		return errMuxChannelClosed
	}
	return err
}

func (ch *MuxChannel) isTerminated() bool {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	return ch.terminated
}

func (ch *MuxChannel) isPeerClose() bool {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	return ch.terminated && ch.termKind == termPeerClose
}

func (ch *MuxChannel) nextChunk() (muxChunk, error) {
	ch.mu.Lock()
	for {
		if ch.inboundHead < len(ch.inbound) {
			chunk := ch.inbound[ch.inboundHead]
			ch.inbound[ch.inboundHead] = muxChunk{}
			ch.inboundHead++
			if ch.inboundHead == len(ch.inbound) {
				ch.inbound = nil
				ch.inboundHead = 0
			} else if ch.inboundHead >= 64 && ch.inboundHead*2 >= len(ch.inbound) {
				remaining := append([]muxChunk(nil), ch.inbound[ch.inboundHead:]...)
				ch.inbound = remaining
				ch.inboundHead = 0
			}
			ch.mu.Unlock()
			return chunk, nil
		}
		if ch.terminated {
			err := ch.pipelineErrorLocked()
			ch.mu.Unlock()
			return muxChunk{}, err
		}
		wait := ch.wait
		ch.mu.Unlock()
		<-wait
		ch.mu.Lock()
	}
}

func (ch *MuxChannel) WaitOpened(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-ch.openedCh:
		ch.mu.Lock()
		defer ch.mu.Unlock()
		if ch.opened && ch.openedErr == nil {
			return nil
		}
		if ch.openedErr != nil {
			return ch.openedErr
		}
		return errors.New("hbb: port forward channel closed before open")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (ch *MuxChannel) sendDataErrorLocked() error {
	err := ch.pipelineErrorLocked()
	if !ch.terminated && ch.pipeCancelErr != nil {
		err = ch.pipeCancelErr
	}
	if errors.Is(err, errMuxChannelComplete) {
		return errMuxChannelClosed
	}
	return err
}

func (ch *MuxChannel) enqueueData(item muxOutbound) error {
	select {
	case <-ch.tunnel.done:
		return ch.tunnel.closedError()
	default:
	}
	select {
	case ch.tunnel.dataQ <- item:
		return nil
	case <-ch.tunnel.done:
		return ch.tunnel.closedError()
	case <-ch.done:
		ch.mu.Lock()
		err := ch.sendDataErrorLocked()
		ch.mu.Unlock()
		return err
	}
}

func (ch *MuxChannel) sendData(p []byte) error {
	payload := append([]byte(nil), p...)
	ch.outMu.Lock()
	defer ch.outMu.Unlock()
	ch.mu.Lock()
	if ch.terminated || ch.dropQueued || ch.pipeCancelErr != nil {
		err := ch.sendDataErrorLocked()
		ch.mu.Unlock()
		return err
	}
	ch.mu.Unlock()
	if err := ch.enqueueData(muxOutbound{
		kind:    muxFrameData,
		channel: ch,
		msg: muxMessage(&pb.PortForwardChannel{Union: &pb.PortForwardChannel_Data{
			Data: &pb.PortForwardData{ChannelId: ch.id, Data: payload},
		}}),
	}); err != nil {
		return err
	}
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if ch.terminated || ch.dropQueued || ch.pipeCancelErr != nil {
		return ch.sendDataErrorLocked()
	}
	return nil
}

func (ch *MuxChannel) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		allow, err := ch.credit.Take(MuxMaxFrame, ch.done)
		if err != nil {
			return total, ch.writeTerminalError()
		}
		n := len(p)
		if n > allow {
			n = allow
		}
		if n <= 0 {
			ch.credit.Refund(allow)
			continue
		}
		ch.credit.Refund(allow - muxCharge(n))
		if err := ch.sendData(p[:n]); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (ch *MuxChannel) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		ch.mu.Lock()
		if ch.pending != nil && len(ch.pending.data) > 0 {
			n := copy(p, ch.pending.data)
			ch.pending.data = ch.pending.data[n:]
			if len(ch.pending.data) == 0 {
				charge := ch.pending.charge
				ch.pending = nil
				ch.mu.Unlock()
				ch.drainAccountingCharge(charge)
				return n, nil
			}
			ch.mu.Unlock()
			return n, nil
		}
		if ch.inboundHead < len(ch.inbound) {
			chunk := ch.inbound[ch.inboundHead]
			ch.inbound[ch.inboundHead] = muxChunk{}
			ch.inboundHead++
			if ch.inboundHead == len(ch.inbound) {
				ch.inbound = nil
				ch.inboundHead = 0
			} else if ch.inboundHead >= 64 && ch.inboundHead*2 >= len(ch.inbound) {
				remaining := append([]muxChunk(nil), ch.inbound[ch.inboundHead:]...)
				ch.inbound = remaining
				ch.inboundHead = 0
			}
			if len(chunk.data) == 0 {
				ch.mu.Unlock()
				ch.drainAccountingCharge(chunk.charge)
				continue
			}
			ch.pending = &chunk
			ch.mu.Unlock()
			continue
		}
		if ch.terminated {
			err := ch.pipelineErrorLocked()
			ch.mu.Unlock()
			if errors.Is(err, errMuxChannelComplete) {
				return 0, io.EOF
			}
			return 0, err
		}
		wait := ch.wait
		ch.mu.Unlock()
		<-wait
	}
}

func (ch *MuxChannel) Close() error {
	ch.terminateLocal(nil)
	return nil
}

func cleanLocalEnd(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) || errors.Is(err, io.ErrClosedPipe)
}

func (ch *MuxChannel) Pipe(local io.ReadWriteCloser) error {
	return ch.PipeContext(context.Background(), local)
}

func (ch *MuxChannel) PipeContext(ctx context.Context, local io.ReadWriteCloser) error {
	if local == nil {
		return errors.New("hbb: port forward pipe requires a local stream")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var localOnce sync.Once
	closeLocal := func() {
		localOnce.Do(func() { _ = local.Close() })
	}
	if err := ctx.Err(); err != nil {
		closeLocal()
		ch.markPipeCancel(err)
		ch.terminateLocalDrop(err)
		return err
	}
	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		done := ch.done
		ctxDone := ctx.Done()
		for {
			select {
			case <-done:
				done = nil
				if !ch.isPeerClose() {
					closeLocal()
				}
			case <-ctxDone:
				ctxDone = nil
				err := ctx.Err()
				closeLocal()
				ch.markPipeCancel(err)
				ch.terminateLocalDrop(err)
			case <-stopWatch:
				return
			}
		}
	}()
	results := make(chan error, 2)
	go func() {
		results <- ch.pipeLocalToTunnel(local, closeLocal)
	}()
	go func() {
		results <- ch.pipeTunnelToLocal(local, closeLocal)
	}()
	first := <-results
	second := <-results
	close(stopWatch)
	<-watchDone
	if err := ctx.Err(); err != nil {
		closeLocal()
		ch.markPipeCancel(err)
		ch.terminateLocalDrop(err)
		return err
	}
	if first != nil {
		return first
	}
	return second
}

func (ch *MuxChannel) pipeLocalToTunnel(local io.ReadWriteCloser, closeLocal func()) error {
	defer func() {
		if !ch.isPeerClose() {
			closeLocal()
		}
	}()
	buf := make([]byte, MuxMaxFrame)
	for {
		allow, err := ch.credit.Take(MuxMaxFrame, ch.done)
		if err != nil {
			return ch.pipeTerminalError()
		}
		readSize := allow
		if readSize > len(buf) {
			readSize = len(buf)
		}
		if readSize <= 0 {
			ch.credit.Refund(allow)
			continue
		}
		n, rerr := local.Read(buf[:readSize])
		if n > 0 {
			ch.credit.Refund(allow - muxCharge(n))
			if err := ch.sendData(buf[:n]); err != nil {
				return ch.pipeSendError(err)
			}
			if rerr != nil {
				if cleanLocalEnd(rerr) {
					if ch.terminateLocal(nil) {
						return nil
					}
					return ch.pipeTerminalError()
				}
				wrapped := fmt.Errorf("local side: %w", rerr)
				if ch.terminateLocal(wrapped) {
					return wrapped
				}
				return ch.pipeTerminalError()
			}
			continue
		}
		ch.credit.Refund(allow)
		if rerr != nil {
			if ch.isTerminated() {
				return ch.pipeTerminalError()
			}
			if cleanLocalEnd(rerr) {
				if ch.terminateLocal(nil) {
					return nil
				}
				return ch.pipeTerminalError()
			}
			wrapped := fmt.Errorf("local side: %w", rerr)
			if ch.terminateLocal(wrapped) {
				return wrapped
			}
			return ch.pipeTerminalError()
		}
	}
}

func (ch *MuxChannel) pipeSendError(err error) error {
	if ch.isTerminated() {
		return ch.pipeTerminalError()
	}
	return err
}

func (ch *MuxChannel) pipeTunnelToLocal(local io.ReadWriteCloser, closeLocal func()) error {
	defer closeLocal()
	for {
		chunk, err := ch.nextChunk()
		if err != nil {
			if errors.Is(err, errMuxChannelComplete) {
				return nil
			}
			return err
		}
		if len(chunk.data) > 0 {
			if _, werr := writeFull(local, chunk.data); werr != nil {
				if ch.isTerminated() {
					return ch.pipeTerminalError()
				}
				wrapped := fmt.Errorf("local side: %w", werr)
				if ch.terminateLocal(wrapped) {
					return wrapped
				}
				return ch.pipeTerminalError()
			}
		}
		ch.drainAccountingCharge(chunk.charge)
	}
}
