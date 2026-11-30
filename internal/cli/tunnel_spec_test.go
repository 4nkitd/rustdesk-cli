package cli

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
)

// Bad -L arguments are usage errors. README documents exit 2 for usage and
// exit 1 for runtime, auth and network failures; a script retrying on 1 would
// otherwise keep retrying a permanently malformed invocation.
func TestParseForwardSpecErrorsAreUsageErrors(t *testing.T) {
	for _, spec := range []string{
		"",
		"3389",
		"3389:localhost",
		"3389:localhost:3389:extra",
		"3389::3389",
		"-1:localhost:22",
		"65536:localhost:22",
		"abc:localhost:22",
		"3389:localhost:0",
		"3389:localhost:abc",
	} {
		_, err := parseForwardSpec(spec)
		if err == nil {
			t.Errorf("parseForwardSpec(%q) accepted", spec)
			continue
		}
		var ue *UsageError
		if !errors.As(err, &ue) {
			t.Errorf("parseForwardSpec(%q) returned %T (%v), want *UsageError", spec, err, err)
		}
	}
}

func TestParseForwardSpec(t *testing.T) {
	for _, tc := range []struct {
		spec string
		want forwardSpec
	}{
		{"3389:localhost:3389", forwardSpec{localPort: 3389, host: "localhost", port: 3389}},
		{"0:localhost:22", forwardSpec{localPort: 0, host: "localhost", port: 22}},
		{"65535:10.0.0.5:65535", forwardSpec{localPort: 65535, host: "10.0.0.5", port: 65535}},
		{"8080: example.internal :80", forwardSpec{localPort: 8080, host: "example.internal", port: 80}},
	} {
		got, err := parseForwardSpec(tc.spec)
		if err != nil {
			t.Errorf("parseForwardSpec(%q) error: %v", tc.spec, err)
			continue
		}
		if got != tc.want {
			t.Errorf("parseForwardSpec(%q) = %+v, want %+v", tc.spec, got, tc.want)
		}
	}
}

// An empty remote host leaves the forward target up to the peer's
// interpretation, so it must be rejected before dialing rather than sent.
func TestParseForwardSpecRejectsBadInput(t *testing.T) {
	for _, spec := range []string{
		"",
		"3389",
		"3389:localhost",
		"3389:localhost:3389:extra",
		"3389::3389",
		"3389:   :3389",
		"-1:localhost:22",
		"65536:localhost:22",
		"abc:localhost:22",
		"3389:localhost:0",
		"3389:localhost:65536",
		"3389:localhost:-1",
		"3389:localhost:abc",
	} {
		if got, err := parseForwardSpec(spec); err == nil {
			t.Errorf("parseForwardSpec(%q) accepted, got %+v", spec, got)
		}
	}
}

// The banner must name the address actually bound. With -L 0:... the kernel
// picks an ephemeral port, and reporting the requested 0 leaves no way to
// find the listener.
func TestForwardBannerReportsBoundAddress(t *testing.T) {
	spec, err := parseForwardSpec("0:localhost:22")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", spec.localPort))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	bound := ln.Addr().(*net.TCPAddr)
	if bound.Port == 0 {
		t.Fatal("expected the kernel to assign a non-zero port")
	}

	banner := forwardBanner(ln.Addr(), spec)
	if strings.Contains(banner, "127.0.0.1:0") {
		t.Fatalf("banner reports the unbound placeholder port: %q", banner)
	}
	want := fmt.Sprintf("listening on 127.0.0.1:%d, forwarding to localhost:22\n", bound.Port)
	if banner != want {
		t.Fatalf("banner = %q, want %q", banner, want)
	}
}

func TestForwardBannerFixedPort(t *testing.T) {
	spec, err := parseForwardSpec("3389:10.0.0.5:3389")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	banner := forwardBanner(ln.Addr(), spec)
	if !strings.HasSuffix(banner, "forwarding to 10.0.0.5:3389\n") {
		t.Fatalf("banner = %q", banner)
	}
}
