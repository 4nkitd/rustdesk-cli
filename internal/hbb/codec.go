package hbb

import (
	"encoding/binary"
	"fmt"
)

type BytesCodec struct {
	raw             bool
	maxPacketLength int
}

func NewBytesCodec() *BytesCodec {
	return &BytesCodec{}
}

func (c *BytesCodec) SetRaw(raw bool) {
	c.raw = raw
}

func (c *BytesCodec) SetMaxPacketLength(maxLen int) {
	c.maxPacketLength = maxLen
}

func decodeFrameHeader(src []byte) (headLen, payloadLen int, ok bool) {
	if len(src) == 0 {
		return 0, 0, false
	}
	headLen = int((src[0] & 0x3) + 1)
	if len(src) < headLen {
		return 0, 0, false
	}
	var n uint32
	switch headLen {
	case 1:
		n = uint32(src[0])
	case 2:
		n = uint32(binary.LittleEndian.Uint16(src[0:2]))
	case 3:
		n = uint32(src[0]) | (uint32(src[1]) << 8) | (uint32(src[2]) << 16)
	case 4:
		n = binary.LittleEndian.Uint32(src[0:4])
	}
	return headLen, int(n >> 2), true
}

func frameLengthHint(src []byte) (int, bool) {
	headLen, payloadLen, ok := decodeFrameHeader(src)
	if !ok {
		return 0, false
	}
	return headLen + payloadLen, true
}

func encodeHeader(dst []byte, length int) []byte {
	if length <= 0x3F {
		dst[0] = byte(length << 2)
		return dst[:1]
	}
	if length <= 0x3FFF {
		binary.LittleEndian.PutUint16(dst, uint16((length<<2)|0x1))
		return dst[:2]
	}
	if length <= 0x3FFFFF {
		h := uint32((length << 2) | 0x2)
		dst[0] = byte(h)
		dst[1] = byte(h >> 8)
		dst[2] = byte(h >> 16)
		return dst[:3]
	}
	if length <= 0x3FFFFFFF {
		binary.LittleEndian.PutUint32(dst, uint32((length<<2)|0x3))
		return dst[:4]
	}
	panic(fmt.Sprintf("hbb: payload length %d exceeds maximum limit (0x3FFFFFFF)", length))
}

func (c *BytesCodec) Encode(data []byte) []byte {
	if c.raw {
		out := make([]byte, len(data))
		copy(out, data)
		return out
	}

	length := len(data)
	var headerBuf [4]byte
	header := encodeHeader(headerBuf[:], length)

	out := make([]byte, len(header)+length)
	copy(out, header)
	copy(out[len(header):], data)
	return out
}

func (c *BytesCodec) DecodeFrame(src *[]byte) ([]byte, bool) {
	frame, ok, _ := c.decodeFrame(src)
	return frame, ok
}

func (c *BytesCodec) decodeFrame(src *[]byte) ([]byte, bool, error) {
	if src == nil || len(*src) == 0 {
		return nil, false, nil
	}

	if c.raw {
		data := *src
		*src = nil
		return data, true, nil
	}

	headLen, payloadLen, ok := decodeFrameHeader(*src)
	if !ok {
		return nil, false, nil
	}
	if c.maxPacketLength > 0 && payloadLen > c.maxPacketLength {
		return nil, false, fmt.Errorf("hbb: frame payload length %d exceeds maximum %d", payloadLen, c.maxPacketLength)
	}

	totalLen := headLen + payloadLen
	if len(*src) < totalLen {
		return nil, false, nil
	}

	// The three-index slice keeps the frame's capacity inside its own bytes.
	// Without it the frame would extend into the region the next append writes.
	frame := (*src)[headLen:totalLen:totalLen]
	*src = (*src)[totalLen:]
	return frame, true, nil
}

// defaultCodec is bounded: package-level DecodeFrame drops the decode error, so
// an unbounded codec would let a caller buffer toward the 1 GiB wire maximum
// while waiting for a frame that never completes.
var defaultCodec = &BytesCodec{maxPacketLength: maxFramePayloadLength}

func Encode(data []byte) []byte {
	return defaultCodec.Encode(data)
}

func DecodeFrame(src *[]byte) ([]byte, bool) {
	return defaultCodec.DecodeFrame(src)
}
