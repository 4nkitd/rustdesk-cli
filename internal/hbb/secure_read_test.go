package hbb

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

type scriptedConn struct {
	data    []byte
	pos     int
	written bytes.Buffer
	chunk   int
	reads   int
}

func (c *scriptedConn) Read(p []byte) (int, error) {
	if c.pos >= len(c.data) {
		return 0, io.EOF
	}
	c.reads++
	end := len(c.data)
	if c.chunk > 0 && c.pos+c.chunk < end {
		end = c.pos + c.chunk
	}
	n := copy(p, c.data[c.pos:end])
	c.pos += n
	return n, nil
}

func (c *scriptedConn) Write(p []byte) (int, error)      { return c.written.Write(p) }
func (c *scriptedConn) Close() error                     { return nil }
func (c *scriptedConn) LocalAddr() net.Addr              { return nil }
func (c *scriptedConn) RemoteAddr() net.Addr             { return nil }
func (c *scriptedConn) SetDeadline(time.Time) error      { return nil }
func (c *scriptedConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scriptedConn) SetWriteDeadline(time.Time) error { return nil }

func framedStream(t testing.TB, payloads ...[]byte) []byte {
	t.Helper()
	var out []byte
	for _, p := range payloads {
		out = append(out, Encode(p)...)
	}
	return out
}

// readFrame runs once per protocol message. A per-call scratch buffer showed up
// as an allocation on every message during file transfers.
func TestReadMessageDoesNotAllocatePerMessage(t *testing.T) {
	payload := bytes.Repeat([]byte{0xAB}, 200)
	sc := NewSecureConn(&repeatingFrameConn{scriptedConn: &scriptedConn{}, frame: Encode(payload)})
	if got, err := sc.ReadMessage(); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("warm-up ReadMessage = %d bytes, %v", len(got), err)
	}
	allocs := testing.AllocsPerRun(100, func() {
		got, err := sc.ReadMessage()
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("ReadMessage = %d bytes, %v", len(got), err)
		}
	})
	if allocs != 0 {
		t.Errorf("ReadMessage allocates %v times per message, want 0", allocs)
	}
}

type repeatingFrameConn struct {
	*scriptedConn
	frame []byte
	pos   int
}

func (c *repeatingFrameConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n := copy(p, c.frame[c.pos:])
	c.pos += n
	if c.pos == len(c.frame) {
		c.pos = 0
	}
	return n, nil
}

// Reusing the scratch buffer must not corrupt frames split across socket reads.
func TestReadMessageHandlesSplitAndCoalescedFrames(t *testing.T) {
	payloads := [][]byte{
		bytes.Repeat([]byte{1}, 10),
		bytes.Repeat([]byte{2}, 5000),
		bytes.Repeat([]byte{3}, 1),
		bytes.Repeat([]byte{4}, 9000),
		{},
		bytes.Repeat([]byte{5}, 63),
		bytes.Repeat([]byte{6}, 64),
		bytes.Repeat([]byte{7}, 16384),
	}
	stream := framedStream(t, payloads...)

	for _, chunk := range []int{1, 3, 7, 64, 1500, 4096, 8192, 0} {
		sc := NewSecureConn(&scriptedConn{data: append([]byte(nil), stream...), chunk: chunk})
		for i, want := range payloads {
			got, err := sc.ReadMessage()
			if err != nil {
				t.Fatalf("chunk=%d message %d: %v", chunk, i, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("chunk=%d message %d: got %d bytes, want %d bytes", chunk, i, len(got), len(want))
			}
		}
		if _, err := sc.ReadMessage(); err != io.EOF {
			t.Fatalf("chunk=%d: expected EOF after last frame, got %v", chunk, err)
		}
	}
}

// A frame handed back by readFrame must stay valid while later frames are read
// into the same buffer.
func TestPreviouslyReturnedFrameSurvivesLaterReads(t *testing.T) {
	first := bytes.Repeat([]byte{0x11}, 100)
	rest := make([][]byte, 0, 33)
	rest = append(rest, first)
	for i := 0; i < 32; i++ {
		rest = append(rest, bytes.Repeat([]byte{byte(0x20 + i)}, 300))
	}
	sc := NewSecureConn(&scriptedConn{data: framedStream(t, rest...), chunk: 97})

	got, err := sc.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	for i := 1; i < len(rest); i++ {
		if _, err := sc.ReadMessage(); err != nil {
			t.Fatalf("ReadMessage %d: %v", i, err)
		}
	}
	if !bytes.Equal(got, first) {
		t.Fatalf("first frame was corrupted by later reads: %x...", got[:8])
	}
}

func TestEncryptedReadRoundTrip(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	writer := NewSecureConn(&scriptedConn{})
	writer.SetKey(key)

	payloads := [][]byte{[]byte("hello"), bytes.Repeat([]byte{9}, 5000), []byte("tail")}
	for _, p := range payloads {
		if _, err := writer.Write(p); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	wire := writer.conn.(*scriptedConn).written.Bytes()

	reader := NewSecureConn(&scriptedConn{data: wire, chunk: 13})
	reader.SetKey(key)
	for i, want := range payloads {
		got, err := reader.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage %d: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("message %d mismatch", i)
		}
	}
}

func TestSparseLargeFrameDoesNotEagerlyAllocate(t *testing.T) {
	var header [4]byte
	binary.LittleEndian.PutUint32(header[:], uint32(maxFramePayloadLength<<2)|0x3)
	data := append(header[:], bytes.Repeat([]byte{1}, 16)...)
	sc := NewSecureConn(&scriptedConn{data: data, chunk: 1})
	if _, err := sc.ReadMessage(); err == nil {
		t.Fatal("incomplete sparse frame decoded unexpectedly")
	}
	if got := cap(sc.readBuf); got > 64<<10 {
		t.Fatalf("sparse frame with 20 received bytes allocated %d bytes", got)
	}
}

func BenchmarkReadMessage(b *testing.B) {
	payload := bytes.Repeat([]byte{0xAB}, 200)
	payloads := make([][]byte, b.N)
	for i := range payloads {
		payloads[i] = payload
	}
	stream := framedStream(b, payloads...)
	sc := NewSecureConn(&scriptedConn{data: stream, chunk: 1500})

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := sc.ReadMessage(); err != nil {
			b.Fatal(err)
		}
	}
}
