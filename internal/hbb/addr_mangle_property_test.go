package hbb

import (
	"math/rand"
	"net/netip"
	"testing"
)

// EncodeAddr/DecodeAddr are ported bit arithmetic that mixes a microsecond
// timestamp into the IPv4 address and port, so a carry between the packed
// fields would only show up on specific values. Cover the space broadly rather
// than relying on a handful of literals.
func TestAddrMangleIPv4RoundTripProperty(t *testing.T) {
	check := func(t *testing.T, want netip.AddrPort) {
		t.Helper()
		if got := DecodeAddr(EncodeAddr(want)); got != want {
			t.Errorf("round-trip %v -> %v", want, got)
		}
	}

	for _, s := range []string{
		"0.0.0.0:0",
		"0.0.0.0:1",
		"0.0.0.0:65535",
		"255.255.255.255:0",
		"255.255.255.255:1",
		"255.255.255.255:65535",
		"127.0.0.1:21116",
		"10.0.0.1:0",
		"192.168.1.1:65535",
		"8.8.8.8:53",
		"1.2.3.4:5",
	} {
		check(t, netip.MustParseAddrPort(s))
	}

	// Values straddling every byte and port boundary.
	for _, b := range []byte{0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff} {
		for _, port := range []uint16{0, 1, 0x7fff, 0x8000, 0xfffe, 0xffff} {
			check(t, netip.AddrPortFrom(netip.AddrFrom4([4]byte{b, b, b, b}), port))
		}
	}

	r := rand.New(rand.NewSource(20261130))
	for i := 0; i < 50000; i++ {
		ip := [4]byte{byte(r.Intn(256)), byte(r.Intn(256)), byte(r.Intn(256)), byte(r.Intn(256))}
		check(t, netip.AddrPortFrom(netip.AddrFrom4(ip), uint16(r.Intn(1<<16))))
	}
}

func TestAddrMangleIPv6RoundTrip(t *testing.T) {
	for _, s := range []string{
		"[::]:0",
		"[::1]:8080",
		"[2001:db8::1]:1",
		"[2001:db8:ff::1111]:65535",
		"[fe80::1]:21116",
		"[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535",
	} {
		want := netip.MustParseAddrPort(s)
		if got := DecodeAddr(EncodeAddr(want)); got != want {
			t.Errorf("round-trip %v -> %v", want, got)
		}
	}
}

// IPv4-mapped IPv6 addresses are unmapped before encoding.
func TestAddrMangleUnmapsIPv4Mapped(t *testing.T) {
	in := netip.MustParseAddrPort("[::ffff:127.0.0.1]:8080")
	want := netip.MustParseAddrPort("127.0.0.1:8080")
	if got := DecodeAddr(EncodeAddr(in)); got != want {
		t.Errorf("round-trip %v -> %v, want %v", in, got, want)
	}
}

// DecodeAddr parses PunchHoleResponse.socket_addr straight off the wire, so
// arbitrary bytes must yield an address rather than a panic.
func TestDecodeAddrSurvivesArbitraryInput(t *testing.T) {
	for _, b := range [][]byte{
		nil,
		{},
		{0xff},
		{0xff, 0xff},
		make([]byte, 15),
		make([]byte, 16),
		make([]byte, 17),
		make([]byte, 18),
		make([]byte, 19),
		make([]byte, 64),
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("DecodeAddr(len=%d) panicked: %v", len(b), r)
				}
			}()
			_ = DecodeAddr(b)
		}()
	}

	r := rand.New(rand.NewSource(7))
	for n := 0; n <= 24; n++ {
		for i := 0; i < 500; i++ {
			b := make([]byte, n)
			r.Read(b)
			func() {
				defer func() {
					if rec := recover(); rec != nil {
						t.Fatalf("DecodeAddr(%x) panicked: %v", b, rec)
					}
				}()
				_ = DecodeAddr(b)
			}()
		}
	}
}

// A wrong length must fail closed to an unusable address rather than a
// plausible-looking one that Connect would dial.
func TestDecodeAddrRejectsWrongIPv6Length(t *testing.T) {
	for _, n := range []int{17, 19, 20, 32} {
		b := make([]byte, n)
		for i := range b {
			b[i] = 0xAB
		}
		got := DecodeAddr(b)
		if got.Port() != 0 {
			t.Errorf("DecodeAddr(len=%d) = %v, want a zero port", n, got)
		}
	}
}

func FuzzDecodeAddr(f *testing.F) {
	f.Add([]byte(nil))
	f.Add([]byte{0})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Add(make([]byte, 18))
	f.Add(EncodeAddr(netip.MustParseAddrPort("192.168.16.32:21116")))
	f.Add(EncodeAddr(netip.MustParseAddrPort("[2001:db8::1]:8080")))

	f.Fuzz(func(t *testing.T, data []byte) {
		addr := DecodeAddr(data)
		// Re-encoding a decoded address must also stay total.
		if addr.IsValid() {
			_ = EncodeAddr(addr)
		}
	})
}

func FuzzEncodeDecodeAddrRoundTrip(f *testing.F) {
	f.Add(uint32(0), uint16(0))
	f.Add(uint32(0xffffffff), uint16(0xffff))
	f.Add(uint32(0x7f000001), uint16(21116))

	f.Fuzz(func(t *testing.T, ip uint32, port uint16) {
		addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{
			byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip),
		}), port)
		if got := DecodeAddr(EncodeAddr(addr)); got != addr {
			t.Fatalf("round-trip %v -> %v", addr, got)
		}
	})
}
