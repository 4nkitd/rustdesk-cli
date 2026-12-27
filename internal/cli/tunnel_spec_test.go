package cli

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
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

func TestParseForwardTarget(t *testing.T) {
	for _, tc := range []struct {
		spec string
		want forwardSpec
	}{
		{"localhost:22", forwardSpec{host: "localhost", port: 22}},
		{"10.0.0.5:65535", forwardSpec{host: "10.0.0.5", port: 65535}},
		{"[::1]:2222", forwardSpec{host: "::1", port: 2222}},
		{" example.internal :80", forwardSpec{host: "example.internal", port: 80}},
	} {
		got, err := parseForwardTarget(tc.spec)
		if err != nil {
			t.Errorf("parseForwardTarget(%q) error: %v", tc.spec, err)
			continue
		}
		if got != tc.want {
			t.Errorf("parseForwardTarget(%q) = %+v, want %+v", tc.spec, got, tc.want)
		}
	}
}

func TestParseForwardTargetRejectsBadInput(t *testing.T) {
	for _, spec := range []string{
		"",
		"localhost",
		":22",
		"   :22",
		"localhost:",
		"localhost:0",
		"localhost:65536",
		"localhost:-1",
		"localhost:abc",
		"localhost: 22",
		"a:b:c",
		"[::1]",
		"::1:22",
		"localhost:22:extra",
	} {
		_, err := parseForwardTarget(spec)
		if err == nil {
			t.Errorf("parseForwardTarget(%q) accepted", spec)
			continue
		}
		var ue *UsageError
		if !errors.As(err, &ue) {
			t.Errorf("parseForwardTarget(%q) returned %T (%v), want *UsageError", spec, err, err)
		}
	}
}

func TestParseTunnelConfig(t *testing.T) {
	listener, err := parseTunnelConfig(
		false,
		[]string{"8080:localhost:80", "8443:10.0.0.5:443"},
		"", false,
		"127.0.0.1", false,
		16,
	)
	if err != nil {
		t.Fatal(err)
	}
	if listener.once || listener.bindIP != "127.0.0.1" || listener.maxConnections != 16 || len(listener.specs) != 2 {
		t.Fatalf("listener config = %+v", listener)
	}
	if listener.specs[0].localPort != 8080 || listener.specs[1].localPort != 8443 {
		t.Fatalf("listener specs = %+v", listener.specs)
	}

	ipv6, err := parseTunnelConfig(false, []string{"8080:localhost:80"}, "", false, "::1", true, 128)
	if err != nil || ipv6.bindIP != "::1" {
		t.Fatalf("IPv6 bind = %+v, %v", ipv6, err)
	}

	onceTo, err := parseTunnelConfig(true, nil, "localhost:22", true, defaultTunnelBind, false, 128)
	if err != nil {
		t.Fatal(err)
	}
	if !onceTo.once || len(onceTo.specs) != 1 || onceTo.specs[0].host != "localhost" || onceTo.specs[0].port != 22 {
		t.Fatalf("--once --to config = %+v", onceTo)
	}

	onceListen, err := parseTunnelConfig(true, []string{"0:localhost:22"}, "", false, defaultTunnelBind, false, 128)
	if err != nil {
		t.Fatal(err)
	}
	if len(onceListen.specs) != 1 || onceListen.specs[0].host != "localhost" || onceListen.specs[0].port != 22 {
		t.Fatalf("--once -L config = %+v", onceListen)
	}
}

func TestParseTunnelConfigValidationErrors(t *testing.T) {
	for _, tc := range []struct {
		name           string
		once           bool
		listen         []string
		to             string
		toSet          bool
		bind           string
		bindSet        bool
		maxConnections int
	}{
		{"listener_missing_listen", false, nil, "", false, defaultTunnelBind, false, 128},
		{"listener_to_rejected", false, []string{"0:localhost:22"}, "localhost:22", true, defaultTunnelBind, false, 128},
		{"listener_bad_listen", false, []string{"0:localhost:22", "bad"}, "", false, defaultTunnelBind, false, 128},
		{"listener_bad_bind_hostname", false, []string{"0:localhost:22"}, "", false, "localhost", true, 128},
		{"listener_bad_bind_empty", false, []string{"0:localhost:22"}, "", false, "", true, 128},
		{"listener_bad_bind_ip", false, []string{"0:localhost:22"}, "", false, "999.1.1.1", true, 128},
		{"listener_bad_max_zero", false, []string{"0:localhost:22"}, "", false, defaultTunnelBind, false, 0},
		{"listener_bad_max_negative", false, []string{"0:localhost:22"}, "", false, defaultTunnelBind, false, -1},
		{"listener_duplicate_fixed_port", false, []string{"8080:localhost:80", "8080:localhost:22"}, "", false, defaultTunnelBind, false, 128},
		{"listener_duplicate_ephemeral", false, []string{"0:localhost:80", "0:localhost:22"}, "", false, defaultTunnelBind, false, 128},
		{"once_missing_target", true, nil, "", false, defaultTunnelBind, false, 128},
		{"once_both_to_and_listen", true, []string{"0:localhost:22"}, "localhost:22", true, defaultTunnelBind, false, 128},
		{"once_multiple_listen", true, []string{"0:localhost:22", "0:localhost:23"}, "", false, defaultTunnelBind, false, 128},
		{"once_to_invalid", true, nil, "localhost:0", true, defaultTunnelBind, false, 128},
		{"once_listen_invalid", true, []string{"bad"}, "", false, defaultTunnelBind, false, 128},
		{"once_bind_rejected", true, nil, "localhost:22", true, "127.0.0.1", true, 128},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseTunnelConfig(
				tc.once, tc.listen, tc.to, tc.toSet, tc.bind, tc.bindSet, tc.maxConnections,
			)
			if err == nil {
				t.Fatal("accepted invalid tunnel configuration")
			}
			var ue *UsageError
			if !errors.As(err, &ue) {
				t.Fatalf("error %T (%v) is not a usage error", err, err)
			}
		})
	}
}

func newTunnelSpecTestRoot(t *testing.T) *cobra.Command {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("RDC_CONFIG", filepath.Join(home, "rdcli.toml"))
	t.Setenv("RDC_PASSWORD", "")
	t.Setenv("RDC_SERVER", "")
	t.Setenv("RDC_KEY", "")
	t.Setenv("RDC_TOKEN", "")
	t.Setenv("RDC_OTP", "")
	root := NewRootCmd()
	root.SilenceErrors = true
	root.SilenceUsage = true
	return root
}

func TestTunnelFlagValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"once_without_target", []string{"tunnel", "123456789", "--once"}, "--once requires"},
		{"once_both_targets", []string{"tunnel", "123456789", "--once", "--to", "localhost:22", "-L", "0:localhost:22"}, "exactly one of"},
		{"once_bind", []string{"tunnel", "123456789", "--once", "--to", "localhost:22", "--bind", "127.0.0.1"}, "--bind is only valid"},
		{"once_bad_to", []string{"tunnel", "123456789", "--once", "--to", "localhost:0"}, "invalid --to port"},
		{"listener_to", []string{"tunnel", "123456789", "--to", "localhost:22"}, "--to requires --once"},
		{"listener_bad_bind", []string{"tunnel", "123456789", "-L", "0:localhost:22", "--bind", "not-an-ip"}, "invalid --bind"},
		{"listener_bad_max", []string{"tunnel", "123456789", "-L", "0:localhost:22", "--max-connections", "0"}, "--max-connections"},
		{"listener_duplicate", []string{"tunnel", "123456789", "-L", "8080:localhost:80", "-L", "8080:localhost:22"}, "duplicate local bind address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := newTunnelSpecTestRoot(t)
			root.SetArgs(tc.args)
			err := root.Execute()
			if err == nil {
				t.Fatal("accepted invalid tunnel flags")
			}
			var ue *UsageError
			if !errors.As(err, &ue) {
				t.Fatalf("error %T (%v) is not a usage error", err, err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err, tc.want)
			}
		})
	}
}

func TestTunnelBindWarning(t *testing.T) {
	for _, loopback := range []string{"127.0.0.1", "::1"} {
		if got := tunnelBindWarning(loopback); got != "" {
			t.Errorf("tunnelBindWarning(%q) = %q, want empty", loopback, got)
		}
	}
	if got := tunnelBindWarning("0.0.0.0"); !strings.Contains(got, "exposes") {
		t.Errorf("tunnelBindWarning(0.0.0.0) = %q, want exposure warning", got)
	}
	if got := tunnelBindWarning("192.0.2.1"); !strings.Contains(got, "exposes") {
		t.Errorf("tunnelBindWarning(192.0.2.1) = %q, want exposure warning", got)
	}
}

func TestTunnelFlagDefaults(t *testing.T) {
	cmd := newTunnelCmd()
	listen := cmd.Flags().Lookup("listen")
	if listen == nil || listen.Value.Type() != "stringArray" {
		t.Fatalf("-L flag is %#v, want stringArray", listen)
	}
	bind := cmd.Flags().Lookup("bind")
	if bind == nil || bind.DefValue != defaultTunnelBind {
		t.Fatalf("--bind default = %#v", bind)
	}
	maxConns := cmd.Flags().Lookup("max-connections")
	if maxConns == nil || maxConns.DefValue != "128" {
		t.Fatalf("--max-connections default = %#v", maxConns)
	}
	if to := cmd.Flags().Lookup("to"); to == nil {
		t.Fatal("missing --to flag")
	}
}
