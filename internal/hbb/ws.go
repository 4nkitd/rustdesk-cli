package hbb

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

const (
	wsGUID             = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsMaxMessageBytes  = 1 << 20
	wsMaxHeaderBytes   = 32 << 10
	wsMaxHeaderCount   = 100
	wsOpContinuation   = 0x0
	wsOpText           = 0x1
	wsOpBinary         = 0x2
	wsOpClose          = 0x8
	wsOpPing           = 0x9
	wsOpPong           = 0xa
	wsControlFrameMax  = 125
	wsHandshakeTimeout = 10 * time.Second
)

func serverIsWebSocket(server string) bool {
	lower := strings.ToLower(strings.TrimSpace(server))
	return strings.HasPrefix(lower, "ws://") || strings.HasPrefix(lower, "wss://") ||
		strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

func normalizeWSServer(server string) string {
	u, err := parseWSURL(server)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(server))
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	return u.String()
}

func parseWSURL(server string) (*url.URL, error) {
	raw := strings.TrimSpace(server)
	lower := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(lower, "http://"):
		raw = "ws://" + raw[len("http://"):]
	case strings.HasPrefix(lower, "https://"):
		raw = "wss://" + raw[len("https://"):]
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("hbb: invalid websocket server %q: %w", server, err)
	}
	if u.Scheme != "ws" && u.Scheme != "wss" {
		return nil, fmt.Errorf("hbb: unsupported server scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("hbb: websocket server host is empty")
	}
	if u.User != nil {
		return nil, errors.New("hbb: websocket server must not contain credentials")
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/ws/id"
	}
	return u, nil
}

func wsHostPort(u *url.URL) (hostport, hostname string, err error) {
	hostname = u.Hostname()
	if hostname == "" {
		return "", "", errors.New("hbb: websocket server host is empty")
	}
	if port := u.Port(); port != "" {
		return net.JoinHostPort(hostname, port), hostname, nil
	}
	if u.Scheme == "wss" {
		return net.JoinHostPort(hostname, "443"), hostname, nil
	}
	return net.JoinHostPort(hostname, "80"), hostname, nil
}

type wsConn struct {
	conn      net.Conn
	br        *bufio.Reader
	readMu    sync.Mutex
	writeMu   sync.Mutex
	closed    atomic.Bool
	maxIn     int
	maxOut    int
	handshake time.Duration
}

func dialWS(ctx context.Context, server string, timeout time.Duration) (*wsConn, error) {
	ctx = normalizeContext(ctx)
	u, err := parseWSURL(server)
	if err != nil {
		return nil, err
	}
	hostport, hostname, err := wsHostPort(u)
	if err != nil {
		return nil, err
	}
	dialTimeout := timeout
	if dialTimeout <= 0 {
		dialTimeout = wsHandshakeTimeout
	}
	dialer := &net.Dialer{Timeout: dialTimeout}
	raw, err := dialer.DialContext(ctx, "tcp", hostport)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("hbb: websocket dial: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	var conn net.Conn = raw
	if u.Scheme == "wss" {
		tlsConn := tls.Client(raw, &tls.Config{
			ServerName: hostname,
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			stop()
			raw.Close()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("hbb: websocket tls handshake: %w", err)
		}
		conn = tlsConn
	}
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	} else {
		_ = conn.SetDeadline(time.Now().Add(wsHandshakeTimeout))
	}

	var keyBytes [16]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		stop()
		conn.Close()
		return nil, fmt.Errorf("hbb: websocket key: %w", err)
	}
	key := base64.StdEncoding.EncodeToString(keyBytes[:])

	path := u.RequestURI()
	var request strings.Builder
	fmt.Fprintf(&request, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&request, "Host: %s\r\n", u.Host)
	request.WriteString("Upgrade: websocket\r\n")
	request.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&request, "Sec-WebSocket-Key: %s\r\n", key)
	request.WriteString("Sec-WebSocket-Version: 13\r\n")
	request.WriteString("\r\n")
	if _, err := writeFull(conn, []byte(request.String())); err != nil {
		stop()
		conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("hbb: websocket handshake write: %w", err)
	}

	br := bufio.NewReaderSize(conn, 4096)
	statusLine, err := readLimitedLine(br, 4096)
	if err != nil {
		stop()
		conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("hbb: websocket handshake: %w", err)
	}
	parts := strings.Fields(statusLine)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/1.") || parts[1] != "101" {
		stop()
		conn.Close()
		return nil, fmt.Errorf("hbb: websocket upgrade rejected: %s", sanitizePeerText(statusLine))
	}
	headers := map[string]string{}
	total := len(statusLine)
	for i := 0; ; i++ {
		line, err := readLimitedLine(br, 4096)
		if err != nil {
			stop()
			conn.Close()
			return nil, fmt.Errorf("hbb: websocket handshake headers: %w", err)
		}
		total += len(line)
		if total > wsMaxHeaderBytes || i > wsMaxHeaderCount {
			stop()
			conn.Close()
			return nil, errors.New("hbb: websocket handshake headers too large")
		}
		if line == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			stop()
			conn.Close()
			return nil, errors.New("hbb: malformed websocket handshake header")
		}
		headers[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(value)
	}
	if !headerHasToken(headers["upgrade"], "websocket") || !headerHasToken(headers["connection"], "upgrade") {
		stop()
		conn.Close()
		return nil, errors.New("hbb: websocket upgrade headers missing")
	}
	sum := sha1.Sum([]byte(key + wsGUID))
	wantAccept := base64.StdEncoding.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(headers["sec-websocket-accept"]), []byte(wantAccept)) != 1 {
		stop()
		conn.Close()
		return nil, errors.New("hbb: invalid websocket accept key")
	}
	_ = conn.SetDeadline(time.Time{})
	ws := &wsConn{
		conn:      conn,
		br:        br,
		maxIn:     wsMaxMessageBytes,
		maxOut:    wsMaxMessageBytes,
		handshake: dialTimeout,
	}
	stop()
	return ws, nil
}

func readLimitedLine(br *bufio.Reader, limit int) (string, error) {
	var b strings.Builder
	for {
		c, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		if c == '\n' {
			break
		}
		if c != '\r' {
			b.WriteByte(c)
		}
		if b.Len() > limit {
			return "", errors.New("line too long")
		}
	}
	return b.String(), nil
}

func headerHasToken(value, token string) bool {
	for _, part := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

func (c *wsConn) SetDeadline(t time.Time) error { return c.conn.SetDeadline(t) }

func (c *wsConn) SetReadDeadline(t time.Time) error { return c.conn.SetReadDeadline(t) }

func (c *wsConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

func (c *wsConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	c.writeMu.Lock()
	_ = c.writeFrameRaw(wsOpClose, nil)
	c.writeMu.Unlock()
	return c.conn.Close()
}

func (c *wsConn) LocalAddr() net.Addr  { return c.conn.LocalAddr() }
func (c *wsConn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }

func (c *wsConn) writeFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return io.ErrClosedPipe
	}
	return c.writeFrameRaw(opcode, payload)
}

func (c *wsConn) writeFrameRaw(opcode byte, payload []byte) error {
	if len(payload) > c.maxOut {
		return fmt.Errorf("hbb: websocket frame too large (%d bytes)", len(payload))
	}
	var header [14]byte
	header[0] = 0x80 | (opcode & 0x0f)
	n := 2
	switch {
	case len(payload) <= 125:
		header[1] = 0x80 | byte(len(payload))
	case len(payload) <= 0xffff:
		header[1] = 0x80 | 126
		binary.BigEndian.PutUint16(header[2:4], uint16(len(payload)))
		n = 4
	default:
		header[1] = 0x80 | 127
		binary.BigEndian.PutUint64(header[2:10], uint64(len(payload)))
		n = 10
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return fmt.Errorf("hbb: websocket mask: %w", err)
	}
	copy(header[n:n+4], mask[:])
	n += 4
	if _, err := writeFull(c.conn, header[:n]); err != nil {
		return err
	}
	buf := make([]byte, min(len(payload), 4096))
	for offset := 0; offset < len(payload); {
		chunk := payload[offset:min(offset+len(buf), len(payload))]
		for i := range chunk {
			buf[i] = chunk[i] ^ mask[(offset+i)&3]
		}
		if _, err := writeFull(c.conn, buf[:len(chunk)]); err != nil {
			return err
		}
		offset += len(chunk)
	}
	return nil
}

func (c *wsConn) readFrame() (fin bool, opcode byte, payload []byte, err error) {
	var head [2]byte
	if _, err := io.ReadFull(c.br, head[:]); err != nil {
		return false, 0, nil, err
	}
	fin = head[0]&0x80 != 0
	if head[0]&0x70 != 0 {
		return false, 0, nil, errors.New("hbb: unexpected websocket extension bits")
	}
	opcode = head[0] & 0x0f
	masked := head[1]&0x80 != 0
	if masked {
		return false, 0, nil, errors.New("hbb: masked websocket frame from server")
	}
	length := uint64(head[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	if opcode >= 0x8 {
		if !fin || length > wsControlFrameMax {
			return false, 0, nil, errors.New("hbb: invalid websocket control frame")
		}
	} else if length > uint64(c.maxIn) {
		return false, 0, nil, fmt.Errorf("hbb: websocket message too large (%d bytes)", length)
	}
	payload = make([]byte, int(length))
	if _, err := io.ReadFull(c.br, payload); err != nil {
		return false, 0, nil, err
	}
	return fin, opcode, payload, nil
}

func (c *wsConn) readMessage() ([]byte, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	var message []byte
	active := false
	for {
		fin, opcode, payload, err := c.readFrame()
		if err != nil {
			return nil, err
		}
		switch opcode {
		case wsOpPing:
			if err := c.writeFrame(wsOpPong, payload); err != nil {
				return nil, err
			}
			continue
		case wsOpPong:
			continue
		case wsOpClose:
			_ = c.writeFrame(wsOpClose, nil)
			return nil, io.EOF
		case wsOpContinuation:
			if !active {
				return nil, errors.New("hbb: unexpected websocket continuation frame")
			}
			if len(message)+len(payload) > c.maxIn {
				return nil, errors.New("hbb: websocket message too large")
			}
			message = append(message, payload...)
			if fin {
				return message, nil
			}
		case wsOpBinary, wsOpText:
			if active {
				return nil, errors.New("hbb: websocket data frame during fragmented message")
			}
			if fin {
				return payload, nil
			}
			active = true
			message = append(message[:0], payload...)
		default:
			return nil, fmt.Errorf("hbb: unsupported websocket opcode %d", opcode)
		}
	}
}

func (c *wsConn) writeRendezvous(msg *pb.RendezvousMessage) error {
	data, err := proto.Marshal(msg)
	if err != nil {
		return fmt.Errorf("hbb: marshal rendezvous message: %w", err)
	}
	return c.writeFrame(wsOpBinary, data)
}

func (c *wsConn) readRendezvous() (*pb.RendezvousMessage, error) {
	data, err := c.readMessage()
	if err != nil {
		return nil, err
	}
	msg := &pb.RendezvousMessage{}
	if err := decodeRendezvousMessage(data, msg); err != nil {
		return nil, fmt.Errorf("hbb: unmarshal rendezvous message: %w", err)
	}
	return msg, nil
}

func punchWSContext(ctx context.Context, server, peerID, key, token string, forceRelay bool, connType pb.ConnType, timeout time.Duration) (punchResult, error) {
	ctx = normalizeContext(ctx)
	if forceRelay {
		return punchResult{}, errors.New("hbb: relay is not supported with a WebSocket rendezvous server (direct-only)")
	}
	var res punchResult
	var lastErr error
	for i := 0; i < punchMaxTry; i++ {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		ws, err := dialWS(ctx, server, timeout)
		if err != nil {
			if ctx.Err() != nil {
				return res, ctx.Err()
			}
			lastErr = err
			continue
		}
		stop := context.AfterFunc(ctx, func() { _ = ws.Close() })
		if timeout > 0 {
			_ = ws.SetDeadline(time.Now().Add(timeout))
		}
		req := &pb.RendezvousMessage{
			Union: &pb.RendezvousMessage_PunchHoleRequest{
				PunchHoleRequest: &pb.PunchHoleRequest{
					Id:         peerID,
					NatType:    pb.NatType_UNKNOWN_NAT,
					LicenceKey: key,
					Token:      token,
					ConnType:   connType,
					Version:    Version,
				},
			},
		}
		werr := ws.writeRendezvous(req)
		var terminalErr error
		completed := false
		if werr != nil {
			lastErr = fmt.Errorf("hbb: websocket punch request: %w", werr)
		}
		for j := 0; j < 5 && werr == nil; j++ {
			msg, rerr := ws.readRendezvous()
			if rerr != nil {
				if ctx.Err() != nil {
					lastErr = ctx.Err()
				} else {
					lastErr = fmt.Errorf("hbb: websocket punch response: %w", rerr)
				}
				break
			}
			switch u := msg.GetUnion().(type) {
			case *pb.RendezvousMessage_PunchHoleResponse:
				ph := u.PunchHoleResponse
				if len(ph.GetSocketAddr()) > 0 {
					res.peerAddr = DecodeAddr(ph.GetSocketAddr())
					res.signedIDPk = ph.GetPk()
					res.relayServer = ph.GetRelayServer()
					res.natType = ph.GetNatType()
					res.isLocal = ph.GetIsLocal()
					completed = true
				} else if ph.GetOtherFailure() != "" {
					terminalErr = peerReason(ph.GetOtherFailure(), token, key)
				} else {
					switch ph.GetFailure() {
					case pb.PunchHoleResponse_ID_NOT_EXIST:
						terminalErr = errors.New("id does not exist")
					case pb.PunchHoleResponse_OFFLINE:
						terminalErr = errors.New("remote desktop is offline")
					case pb.PunchHoleResponse_LICENSE_MISMATCH:
						terminalErr = errors.New("key mismatch")
					case pb.PunchHoleResponse_LICENSE_OVERUSE:
						terminalErr = errors.New("key overuse")
					default:
						lastErr = errors.New("punch hole failed")
					}
				}
			case *pb.RendezvousMessage_RelayResponse:
				rr := u.RelayResponse
				res.relayServer = rr.GetRelayServer()
				res.signedIDPk = rr.GetPk()
				res.uuid = rr.GetUuid()
				if rr.GetRefuseReason() != "" {
					terminalErr = peerReason(rr.GetRefuseReason(), token, key)
				} else {
					completed = true
				}
			case *pb.RendezvousMessage_KeyExchange:
				continue
			default:
				lastErr = fmt.Errorf("hbb: unexpected rendezvous message %T", u)
			}
			if completed || terminalErr != nil {
				break
			}
		}
		stop()
		_ = ws.Close()
		if completed {
			return res, nil
		}
		if terminalErr != nil {
			return res, terminalErr
		}
		if err := ctx.Err(); err != nil {
			return res, err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no response from rendezvous server")
	}
	return res, lastErr
}

func queryOnlineWS(ctx context.Context, server string, peerIDs []string, timeout time.Duration) (map[string]bool, time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	ws, err := dialWS(ctx, server, timeout)
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, err
	}
	defer ws.Close()
	stop := context.AfterFunc(ctx, func() { _ = ws.Close() })
	defer stop()
	if deadline := onlineDeadline(ctx, timeout); !deadline.IsZero() {
		_ = ws.SetDeadline(deadline)
	}
	req := &pb.RendezvousMessage{
		Union: &pb.RendezvousMessage_OnlineRequest{
			OnlineRequest: &pb.OnlineRequest{Peers: peerIDs},
		},
	}
	start := time.Now()
	if err := ws.writeRendezvous(req); err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, fmt.Errorf("hbb: websocket online request: %w", err)
	}
	for {
		msg, err := ws.readRendezvous()
		if err != nil {
			if ctx.Err() != nil {
				return nil, 0, ctx.Err()
			}
			return nil, 0, fmt.Errorf("hbb: websocket online response: %w", err)
		}
		if ol := msg.GetOnlineResponse(); ol != nil {
			result := make(map[string]bool, len(peerIDs))
			for i, id := range peerIDs {
				result[id] = false
				byteIdx := i / 8
				if byteIdx < len(ol.GetStates()) {
					result[id] = ol.GetStates()[byteIdx]&(0x01<<(7-i%8)) != 0
				}
			}
			return result, time.Since(start), nil
		}
	}
}
