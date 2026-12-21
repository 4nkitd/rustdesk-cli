package hbb

import (
	"bytes"
	"net"
	"testing"
	"time"
)

type benchFrameConn struct {
	frame []byte
	off   int
	reads int
}

func (c *benchFrameConn) Read(p []byte) (int, error) {
	if c.off >= len(c.frame) {
		c.off = 0
	}
	n := copy(p, c.frame[c.off:])
	c.off += n
	c.reads++
	return n, nil
}

func (c *benchFrameConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *benchFrameConn) Close() error                     { return nil }
func (c *benchFrameConn) LocalAddr() net.Addr              { return nil }
func (c *benchFrameConn) RemoteAddr() net.Addr             { return nil }
func (c *benchFrameConn) SetDeadline(time.Time) error      { return nil }
func (c *benchFrameConn) SetReadDeadline(time.Time) error  { return nil }
func (c *benchFrameConn) SetWriteDeadline(time.Time) error { return nil }

type benchDiscardConn struct {
	written int64
}

func (c *benchDiscardConn) Read(p []byte) (int, error) { return 0, nil }
func (c *benchDiscardConn) Write(p []byte) (int, error) {
	c.written += int64(len(p))
	return len(p), nil
}
func (c *benchDiscardConn) Close() error                     { return nil }
func (c *benchDiscardConn) LocalAddr() net.Addr              { return nil }
func (c *benchDiscardConn) RemoteAddr() net.Addr             { return nil }
func (c *benchDiscardConn) SetDeadline(time.Time) error      { return nil }
func (c *benchDiscardConn) SetReadDeadline(time.Time) error  { return nil }
func (c *benchDiscardConn) SetWriteDeadline(time.Time) error { return nil }

func benchKey() [32]byte {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

func BenchmarkReadMessage64K(b *testing.B) {
	const payloadSize = 64 << 10
	key := benchKey()
	payload := bytes.Repeat([]byte{0xA5}, payloadSize)
	frame := Encode(NewEncryptor(key).Encrypt(payload))
	conn := &benchFrameConn{frame: frame}
	sc := NewSecureConn(conn)
	sc.SetKey(key)

	b.SetBytes(payloadSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Reuse one pre-encrypted frame by restarting the nonce each op.
		sc.encryptor.recvCount = 0
		conn.off = 0
		msg, err := sc.ReadMessage()
		if err != nil {
			b.Fatal(err)
		}
		if len(msg) != payloadSize {
			b.Fatalf("got %d bytes, want %d", len(msg), payloadSize)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(conn.reads)/float64(b.N), "reads/op")
}

func BenchmarkWrite64K(b *testing.B) {
	const payloadSize = 64 << 10
	key := benchKey()
	payload := bytes.Repeat([]byte{0x5A}, payloadSize)
	conn := &benchDiscardConn{}
	sc := NewSecureConn(conn)
	sc.SetKey(key)

	b.SetBytes(payloadSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n, err := sc.Write(payload)
		if err != nil {
			b.Fatal(err)
		}
		if n != payloadSize {
			b.Fatalf("wrote %d bytes, want %d", n, payloadSize)
		}
	}
	b.StopTimer()
	_ = conn.written
}
