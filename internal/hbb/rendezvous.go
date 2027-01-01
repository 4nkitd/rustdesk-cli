package hbb

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

const DefaultRendezvousServer = "rs-ny.rustdesk.com:21116"

func normalizeServerAddr(server string) string {
	if server == "" {
		return DefaultRendezvousServer
	}
	if serverIsWebSocket(server) {
		return normalizeWSServer(server)
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		return net.JoinHostPort(server, "21116")
	}
	return server
}

func readRendezvousMessage(conn net.Conn) (*pb.RendezvousMessage, error) {
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:1]); err != nil {
		return nil, err
	}
	headerLen := int(header[0]&3) + 1
	if _, err := io.ReadFull(conn, header[1:headerLen]); err != nil {
		return nil, err
	}
	length := binary.LittleEndian.Uint32(header[:]) >> 2
	if length > maxFramePayloadLength {
		return nil, fmt.Errorf("hbb: rendezvous frame length %d exceeds maximum %d", length, maxFramePayloadLength)
	}
	frame := make([]byte, int(length))
	if _, err := io.ReadFull(conn, frame); err != nil {
		return nil, err
	}
	msg := &pb.RendezvousMessage{}
	if err := decodeRendezvousMessage(frame, msg); err != nil {
		return nil, fmt.Errorf("hbb: unmarshal rendezvous message: %w", err)
	}
	return msg, nil
}

func writeRendezvousMessage(conn net.Conn, msg *pb.RendezvousMessage) error {
	data, err := proto.Marshal(msg)
	if err != nil {
		return fmt.Errorf("hbb: marshal rendezvous message: %w", err)
	}
	framed := Encode(data)
	_, err = writeFull(conn, framed)
	return err
}

// QueryOnline checks the online state of peers via the rendezvous server.
// It tries UDP on the rendezvous port first (classic hbbs behaviour), then
// falls back to TCP on port-1 (current hbbs OnlineRequest listener). Returns
// a per-id online map and the round-trip latency of the successful query.
func QueryOnline(server string, peerIDs []string, timeout time.Duration) (map[string]bool, time.Duration, error) {
	if serverIsWebSocket(server) {
		ctx := context.Background()
		cancel := func() {}
		if timeout > 0 {
			ctx, cancel = context.WithTimeout(ctx, timeout)
		} else {
			ctx, cancel = context.WithCancel(ctx)
		}
		defer cancel()
		result, latency, err := queryOnlineWS(ctx, server, peerIDs, timeout)
		if err != nil && ctx.Err() != nil && timeout > 0 {
			return nil, 0, ctx.Err()
		}
		return result, latency, err
	}
	return queryOnlineWithDial(server, peerIDs, timeout, defaultOnlineTCPDial)
}

type onlineDialFunc func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error)

func defaultOnlineTCPDial(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
}

func queryOnlineWithDial(server string, peerIDs []string, timeout time.Duration, dial onlineDialFunc) (map[string]bool, time.Duration, error) {
	result := make(map[string]bool, len(peerIDs))
	for _, id := range peerIDs {
		result[id] = false
	}
	if len(peerIDs) == 0 {
		return result, 0, nil
	}

	host, port, err := net.SplitHostPort(normalizeServerAddr(server))
	if err != nil {
		return nil, 0, fmt.Errorf("hbb: invalid server %s: %w", server, err)
	}
	tcpPort := port
	if p, err := strconv.ParseUint(tcpPort, 10, 16); err == nil && p > 0 {
		tcpPort = strconv.FormatUint(p-1, 10)
	}
	tcpAddr := net.JoinHostPort(host, tcpPort)

	req := &pb.RendezvousMessage{
		Union: &pb.RendezvousMessage_OnlineRequest{
			OnlineRequest: &pb.OnlineRequest{Peers: peerIDs},
		},
	}
	data, err := proto.Marshal(req)
	if err != nil {
		return nil, 0, fmt.Errorf("hbb: marshal online request: %w", err)
	}
	// hbbs parses raw protobuf over UDP and BytesCodec frames over TCP.
	framed := Encode(data)

	apply := func(states []byte) {
		for i, id := range peerIDs {
			byteIdx := i / 8
			if byteIdx < len(states) {
				result[id] = states[byteIdx]&(0x01<<(7-i%8)) != 0
			}
		}
	}

	ctx := context.Background()
	cancel := func() {}
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
	} else {
		ctx, cancel = context.WithCancel(ctx)
	}
	defer cancel()
	type onlineResult struct {
		states  []byte
		latency time.Duration
		err     error
	}
	results := make(chan onlineResult, 2)
	go func() {
		states, latency, err := queryOnlineUDP(ctx, host, port, data, timeout)
		results <- onlineResult{states, latency, err}
	}()
	go func() {
		states, latency, err := queryOnlineTCPWithDial(ctx, tcpAddr, framed, timeout, dial)
		if err != nil {
			states, latency, err = queryOnlineTCPWithDial(ctx, normalizeServerAddr(server), framed, timeout, dial)
		}
		results <- onlineResult{states, latency, err}
	}()
	var lastErr error
	for i := 0; i < 2; i++ {
		r := <-results
		if r.err == nil {
			apply(r.states)
			return result, r.latency, nil
		}
		lastErr = r.err
	}
	return nil, 0, lastErr
}

func onlineDeadline(ctx context.Context, timeout time.Duration) time.Time {
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	if ctxDeadline, ok := ctx.Deadline(); ok && (deadline.IsZero() || ctxDeadline.Before(deadline)) {
		deadline = ctxDeadline
	}
	return deadline
}

func queryOnlineUDP(ctx context.Context, host, port string, framed []byte, timeout time.Duration) ([]byte, time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "udp", net.JoinHostPort(host, port))
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, fmt.Errorf("hbb: udp online socket: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	// Legacy hbbs answered OnlineRequest over UDP; current hbbs only answers
	// on TCP port-1. Keep the UDP probe short so the TCP fallback is fast.
	udpTimeout := 700 * time.Millisecond
	if timeout > 0 && timeout < udpTimeout {
		udpTimeout = timeout
	}
	start := time.Now()
	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		deadline := onlineDeadline(ctx, udpTimeout)
		if !deadline.IsZero() {
			_ = conn.SetDeadline(deadline)
		}
		if _, err := conn.Write(framed); err != nil {
			if ctx.Err() != nil {
				return nil, 0, ctx.Err()
			}
			return nil, 0, fmt.Errorf("hbb: udp online request: %w", err)
		}
		buf := make([]byte, 4096)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				if ctx.Err() != nil {
					return nil, 0, ctx.Err()
				}
				break
			}
			msg := &pb.RendezvousMessage{}
			if err := decodeRendezvousMessage(buf[:n], msg); err != nil {
				continue
			}
			if ol := msg.GetOnlineResponse(); ol != nil {
				return ol.GetStates(), time.Since(start), nil
			}
		}
	}
	return nil, 0, errors.New("hbb: no online response over udp")
}

func queryOnlineTCP(ctx context.Context, addr string, framed []byte, timeout time.Duration) ([]byte, time.Duration, error) {
	return queryOnlineTCPWithDial(ctx, addr, framed, timeout, defaultOnlineTCPDial)
}

func queryOnlineTCPWithDial(ctx context.Context, addr string, framed []byte, timeout time.Duration, dial onlineDialFunc) ([]byte, time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	conn, err := dial(ctx, addr, timeout)
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, fmt.Errorf("hbb: connect online server: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline := onlineDeadline(ctx, timeout); !deadline.IsZero() {
		_ = conn.SetDeadline(deadline)
	}
	start := time.Now()
	if _, err := conn.Write(framed); err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, fmt.Errorf("hbb: send online request: %w", err)
	}
	var readBuf []byte
	tmp := make([]byte, 4096)
	// Bound the frame length explicitly: the two-value DecodeFrame helper
	// discards the decode error, so an over-long declared frame would just keep
	// this loop reading until the deadline.
	codec := BytesCodec{maxPacketLength: maxFramePayloadLength}
	for {
		frame, ok, decErr := codec.decodeFrame(&readBuf)
		if decErr != nil {
			return nil, 0, fmt.Errorf("hbb: online response: %w", decErr)
		}
		if ok {
			msg := &pb.RendezvousMessage{}
			if err := decodeRendezvousMessage(frame, msg); err != nil {
				return nil, 0, fmt.Errorf("hbb: unmarshal online response: %w", err)
			}
			if ol := msg.GetOnlineResponse(); ol != nil {
				return ol.GetStates(), time.Since(start), nil
			}
			continue
		}
		n, err := conn.Read(tmp)
		if n > 0 {
			readBuf = append(readBuf, tmp[:n]...)
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, 0, ctx.Err()
			}
			return nil, 0, fmt.Errorf("hbb: read online response: %w", err)
		}
	}
}

func CheckOnline(server string, peerID string, timeout time.Duration) (bool, error) {
	res, _, err := QueryOnline(server, []string{peerID}, timeout)
	if err != nil {
		return false, err
	}
	return res[peerID], nil
}
