package hbb

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// queryOnlineTCP decoded with the package-level helper, which discards the
// decode error. An over-long declared frame therefore made the loop buffer
// toward the 1 GiB wire maximum instead of failing fast.
func TestQueryOnlineTCPRejectsOverlongFrame(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var served atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// Drain the request, then declare a frame far beyond the cap and
		// stream filler for as long as the client keeps reading.
		go func() { _, _ = io.Copy(io.Discard, conn) }()

		const declared = 900 << 20
		var header [4]byte
		binary.LittleEndian.PutUint32(header[:], uint32(declared<<2)|0x3)
		if _, err := conn.Write(header[:]); err != nil {
			return
		}
		filler := make([]byte, 64<<10)
		for {
			n, err := conn.Write(filler)
			served.Add(int64(n))
			if err != nil || served.Load() > 256<<20 {
				return
			}
		}
	}()

	start := time.Now()
	_, _, err = queryOnlineTCP(context.Background(), ln.Addr().String(), Encode([]byte("ping")), 5*time.Second)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected an error for an over-long declared frame")
	}
	if !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("expected a frame-length error, got %v", err)
	}
	if elapsed > 3*time.Second {
		t.Errorf("took %v: the client kept buffering instead of failing fast", elapsed)
	}
	if got := served.Load(); got > maxFramePayloadLength {
		t.Errorf("server streamed %d bytes before the client gave up", got)
	}
	<-done
}

// The package-level helper must carry the same cap, because it hides the error.
func TestDefaultCodecIsBounded(t *testing.T) {
	var header [4]byte
	binary.LittleEndian.PutUint32(header[:], uint32((maxFramePayloadLength+1)<<2)|0x3)
	buf := append([]byte(nil), header[:]...)

	if frame, ok := DecodeFrame(&buf); ok {
		t.Fatalf("decoded an over-long frame of %d bytes", len(frame))
	}
	if _, _, err := defaultCodec.decodeFrame(&buf); err == nil {
		t.Fatal("defaultCodec accepted a frame beyond the payload limit")
	}

	// A frame inside the limit still round-trips through the package helper.
	payload := []byte("hello")
	ok := false
	src := Encode(payload)
	frame, ok := DecodeFrame(&src)
	if !ok || string(frame) != "hello" {
		t.Fatalf("in-limit frame failed to decode: ok=%v frame=%q", ok, frame)
	}
}

// decodeFrame returns a slice of the caller's buffer. Its capacity must stop at
// the frame so an append into the buffer cannot reach into it.
func TestDecodeFrameCapacityStopsAtFrameEnd(t *testing.T) {
	src := append(Encode([]byte("abcd")), Encode([]byte("efgh"))...)
	codec := BytesCodec{maxPacketLength: maxFramePayloadLength}

	frame, ok, err := codec.decodeFrame(&src)
	if err != nil || !ok {
		t.Fatalf("decodeFrame: ok=%v err=%v", ok, err)
	}
	if string(frame) != "abcd" {
		t.Fatalf("frame = %q", frame)
	}
	if cap(frame) != len(frame) {
		t.Fatalf("cap(frame) = %d, len = %d: the frame extends into the live buffer", cap(frame), len(frame))
	}

	// Appending to the returned frame must not disturb the bytes still queued.
	_ = append(frame, 'X')
	next, ok, err := codec.decodeFrame(&src)
	if err != nil || !ok {
		t.Fatalf("second decodeFrame: ok=%v err=%v", ok, err)
	}
	if string(next) != "efgh" {
		t.Fatalf("appending to a returned frame corrupted the next one: %q", next)
	}
}
