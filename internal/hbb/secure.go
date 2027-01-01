package hbb

import (
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/nacl/secretbox"
)

type streamMode int

const (
	modeFramed streamMode = iota
	modeEncrypted
	modeRaw
)

// Limit wire payloads, including encryption overhead, while allowing large
// screenshots and file-transfer messages. The wire format itself allows 1 GiB.
const maxFramePayloadLength = 64 << 20

// SecureConn is a framed stream that can be plaintext, secretbox-encrypted,
// or raw (unframed). It mirrors hbb_common tcp::FramedStream.
// Writes may run concurrently with each other and with a single reader.
// Callers must serialize reads and keep SetKey/SetRaw exclusive of all I/O
// and mode inspection. SetMaxPacketLength is atomic and may be called
// concurrently, but changing it while a frame is being read or written only
// affects subsequent checks; callers normally set it once before starting I/O.
// Underlying must not be used for concurrent direct I/O.
type SecureConn struct {
	conn         net.Conn
	mode         streamMode
	encryptor    *Encryptor
	readBuf      []byte
	decBuf       []byte
	readErr      error
	writeMu      sync.Mutex
	writeErr     error
	writeHdr     [4]byte
	writeVec     [2][]byte
	maxPacketLen atomic.Int64
}

func NewSecureConn(conn net.Conn) *SecureConn {
	s := &SecureConn{
		conn: conn,
		mode: modeFramed,
	}
	s.maxPacketLen.Store(maxFramePayloadLength)
	return s
}

// SetMaxPacketLength overrides the per-connection frame payload cap. It is
// safe to call concurrently, and a non-positive value restores the default.
func (s *SecureConn) SetMaxPacketLength(maxLen int) {
	if maxLen <= 0 {
		maxLen = maxFramePayloadLength
	}
	s.maxPacketLen.Store(int64(maxLen))
}

func (s *SecureConn) maxPacketLength() int {
	maxLen := int(s.maxPacketLen.Load())
	if maxLen <= 0 {
		return maxFramePayloadLength
	}
	return maxLen
}

// SetKey switches from plaintext framing to encrypted framing. The given key
// is used for both directions; counters start at 1 as in tcp.rs.
func (s *SecureConn) SetKey(key [32]byte) {
	s.encryptor = NewEncryptor(key)
	s.mode = modeEncrypted
}

func (s *SecureConn) SetRaw() {
	s.mode = modeRaw
	s.encryptor = nil
	s.decBuf = nil
}

func (s *SecureConn) IsSecured() bool {
	return s.mode == modeEncrypted
}

func (s *SecureConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	for {
		if len(s.decBuf) > 0 {
			n := copy(p, s.decBuf)
			s.decBuf = s.decBuf[n:]
			return n, nil
		}

		if s.mode == modeRaw {
			if len(s.readBuf) > 0 {
				n := copy(p, s.readBuf)
				s.readBuf = s.readBuf[n:]
				return n, nil
			}
			if s.readErr != nil {
				err := s.readErr
				s.readErr = nil
				return 0, err
			}
			return s.conn.Read(p)
		}

		frame, err := s.readFrame()
		if err != nil {
			return 0, err
		}
		if err := s.decryptFrame(frame); err != nil {
			return 0, err
		}
	}
}

func (s *SecureConn) decryptFrame(frame []byte) error {
	if s.mode == modeEncrypted {
		if len(frame) <= 1 {
			// hbb_common tcp.rs skips empty/1-byte frames without
			// decrypting them or advancing the nonce counter.
			s.decBuf = frame
			return nil
		}
		plaintext, err := s.encryptor.Decrypt(frame)
		if err != nil {
			return err
		}
		s.decBuf = plaintext
		return nil
	}
	s.decBuf = frame
	return nil
}

func (s *SecureConn) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.writeErr != nil {
		return 0, s.writeErr
	}
	if s.mode == modeRaw {
		return writeFull(s.conn, p)
	}
	maxLen := s.maxPacketLength()
	if s.mode == modeEncrypted {
		maxLen -= secretbox.Overhead
	}
	if len(p) > maxLen {
		return 0, fmt.Errorf("hbb: message length %d exceeds maximum %d", len(p), maxLen)
	}
	payload := p
	if s.mode == modeEncrypted {
		payload = s.encryptor.Encrypt(p)
	}
	header := encodeHeader(s.writeHdr[:], len(payload))
	if err := s.writeFrame(header, payload); err != nil {
		// A partial frame or advanced nonce makes further framed writes unsafe.
		s.writeErr = err
		return 0, err
	}
	return len(p), nil
}

// writeFrame sends the header and payload without copying them together. TCP
// and Unix sockets use writev via net.Buffers; other net.Conn implementations
// fall back to sequential full writes. Both preserve partial-write errors.
func (s *SecureConn) writeFrame(header, payload []byte) error {
	switch s.conn.(type) {
	case *net.TCPConn, *net.UnixConn:
		vec := net.Buffers(s.writeVec[:])
		vec[0] = header
		vec[1] = payload
		_, err := vec.WriteTo(s.conn)
		return err
	}
	if _, err := writeFull(s.conn, header); err != nil {
		return err
	}
	_, err := writeFull(s.conn, payload)
	return err
}

func writeFull(w io.Writer, p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n, err := w.Write(p)
		total += n
		p = p[n:]
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

// ReadMessage reads one full frame and returns it decrypted/plain as raw bytes.
func (s *SecureConn) ReadMessage() ([]byte, error) {
	frame, err := s.readFrame()
	if err != nil {
		return nil, err
	}
	if s.mode == modeEncrypted && len(frame) > 1 {
		return s.encryptor.Decrypt(frame)
	}
	return frame, nil
}

// Read directly into readBuf, growing it once to the declared frame length so
// a 64 KiB frame takes a couple of socket reads rather than 16+ 4 KiB ones.
// Growth stays incremental for giant declared frames so a small header cannot
// force a large allocation before the bytes arrive.
const (
	readScratchSize     = 4096
	readGrowFloor       = 64 << 10
	readDirectGrowLimit = 256 << 10
)

func (s *SecureConn) readFrame() ([]byte, error) {
	maxPayload := s.maxPacketLength()
	codec := BytesCodec{maxPacketLength: maxPayload}
	for {
		frame, ok, err := codec.decodeFrame(&s.readBuf)
		if err != nil {
			return nil, err
		}
		if ok {
			return frame, nil
		}
		if s.readErr != nil {
			err := s.readErr
			s.readErr = nil
			return nil, err
		}
		if _, payloadLen, hint := decodeFrameHeader(s.readBuf); hint && payloadLen > maxPayload {
			return nil, fmt.Errorf("hbb: frame payload length %d exceeds maximum %d", payloadLen, maxPayload)
		}
		s.ensureReadSpace()
		var n int
		n, s.readErr = s.conn.Read(s.readBuf[len(s.readBuf):cap(s.readBuf)])
		if n > 0 {
			s.readBuf = s.readBuf[:len(s.readBuf)+n]
		}
	}
}

func (s *SecureConn) ensureReadSpace() {
	total, hasHint := frameLengthHint(s.readBuf)
	if len(s.readBuf) < cap(s.readBuf) {
		if !hasHint || total <= cap(s.readBuf) || total > readDirectGrowLimit {
			return
		}
	}
	newCap := cap(s.readBuf) * 2
	if newCap < readScratchSize {
		newCap = readScratchSize
	}
	if hasHint && total > newCap {
		if total <= readDirectGrowLimit {
			newCap = total
		} else if newCap < readGrowFloor {
			newCap = readGrowFloor
		}
	}
	if hasHint && newCap > total {
		newCap = total
	}
	if newCap <= len(s.readBuf) {
		newCap = len(s.readBuf) + readScratchSize
	}
	buf := make([]byte, len(s.readBuf), newCap)
	copy(buf, s.readBuf)
	s.readBuf = buf
}

func (s *SecureConn) Close() error {
	return s.conn.Close()
}

func (s *SecureConn) LocalAddr() net.Addr {
	return s.conn.LocalAddr()
}

func (s *SecureConn) RemoteAddr() net.Addr {
	return s.conn.RemoteAddr()
}

func (s *SecureConn) SetDeadline(t time.Time) error {
	return s.conn.SetDeadline(t)
}

func (s *SecureConn) SetReadDeadline(t time.Time) error {
	return s.conn.SetReadDeadline(t)
}

func (s *SecureConn) SetWriteDeadline(t time.Time) error {
	return s.conn.SetWriteDeadline(t)
}

func (s *SecureConn) Underlying() net.Conn {
	return s.conn
}
