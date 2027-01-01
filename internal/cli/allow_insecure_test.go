package cli

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/4nkitd/rustdesk-cli/internal/config"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

const insecureRefusal = "insecure direct connection to"

func TestInsecureConsentPerPeer(t *testing.T) {
	setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{
		"192.0.2.10": {Name: "home-vpn", AllowInsecure: true},
		"192.0.2.20": {Name: "home-lan"},
		"123456789":  {Name: "office", AllowInsecure: true},
	}})
	allow := writePolicyFile(t, `{"version":1,"allow_insecure":true}`)
	deny := writePolicyFile(t, `{"version":1}`)
	for _, tc := range []struct {
		name, ref, policy string
		yes, want, denied bool
	}{
		{name: "alias of an allowed peer", ref: "home-vpn", want: true},
		{name: "address of an allowed peer", ref: "192.0.2.10", want: true},
		{name: "allowed peer with --yes", ref: "home-vpn", yes: true, want: true},
		{name: "same address with a port", ref: "192.0.2.10:21118"},
		{name: "peer without the setting", ref: "home-lan"},
		{name: "peer without the setting with --yes", ref: "home-lan", yes: true, want: true},
		{name: "unconfigured address", ref: "192.0.2.30"},
		{name: "RustDesk ID ignores the setting", ref: "office"},
		{name: "RustDesk ID with --yes", ref: "office", yes: true, want: true},
		{name: "policy permits", ref: "home-vpn", policy: allow, want: true},
		{name: "policy denies", ref: "home-vpn", policy: deny, denied: true},
		{name: "policy ignores a refused peer", ref: "home-lan", policy: deny},
		{name: "policy ignores a RustDesk ID", ref: "office", policy: deny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newPolicyCommand(t)
			args := []string{"--policy", tc.policy}
			if tc.yes {
				args = append(args, "--yes")
			}
			if err := cmd.ParseFlags(args); err != nil {
				t.Fatal(err)
			}
			id, password, _, err := resolveTarget(cmd, []string{tc.ref})
			if err != nil {
				t.Fatal(err)
			}
			opts, err := dialOptsChecked(cmd, id, password, pb.ConnType_TERMINAL)
			if tc.denied {
				if !isPolicyError(err) || opts.Yes {
					t.Fatalf("opts.Yes = %v, err = %v; want a policy denial", opts.Yes, err)
				}
				return
			}
			if err != nil || opts.Yes != tc.want {
				t.Fatalf("opts.Yes = %v, err = %v; want %v", opts.Yes, err, tc.want)
			}
		})
	}
}

func TestAllowInsecureReachesDialingCommands(t *testing.T) {
	setupExecTestEnv(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var dials atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			conn.Close()
		}
	}()
	peer := listener.Addr().String()
	source := filepath.Join(t.TempDir(), "source")
	if err := os.WriteFile(source, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	commands := map[string][]string{
		"sh":            {"sh", "true"},
		"ls":            {"ls"},
		"cp":            {"cp", "-d", "up", "--overwrite", source, "/tmp/x"},
		"mkdir":         {"mkdir", "/tmp/x"},
		"info":          {"info"},
		"clipboard get": {"clipboard", "get"},
		"screenshot":    {"screenshot", "-o", filepath.Join(t.TempDir(), "s.png")},
		"exec":          {"exec", "--target", peer, "--", "true"},
	}
	for _, allowed := range []bool{false, true} {
		saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{
			peer:         {Name: "loopback", AllowInsecure: allowed},
			"192.0.2.10": {Name: "other", AllowInsecure: !allowed},
		}})
		for name, args := range commands {
			before := dials.Load()
			out, err := runCLI(t, append([]string{"-c", "loopback", "--timeout", "2s"}, args...)...)
			if err == nil {
				t.Fatalf("%s: a peer that hangs up must fail", name)
			}
			text := out + err.Error()
			if dialed := dials.Load() > before; dialed != allowed {
				t.Errorf("%s: allow_insecure=%v, dialed=%v: %s", name, allowed, dialed, text)
			}
			if refused := strings.Contains(text, insecureRefusal); name != "info" && refused == allowed {
				t.Errorf("%s: allow_insecure=%v, refused=%v: %s", name, allowed, refused, text)
			}
		}
	}
}

func TestAllowInsecureIsNotDestructiveConsent(t *testing.T) {
	setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{"192.0.2.10": {Name: "home-vpn", AllowInsecure: true}}})
	for want, args := range map[string][]string{
		"--confirm-delete": {"rm", "/work/file"},
		"--overwrite":      {"rename", "/work/file", "new"},
		"uploads require":  {"cp", "-d", "up", "local", "/remote"},
	} {
		if _, err := runCLI(t, append([]string{"-c", "home-vpn"}, args...)...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: err = %v, want %q", args, err, want)
		}
	}
}

func TestAllowInsecureDoesNotOpenSessions(t *testing.T) {
	setupExecTestEnv(t)
	t.Setenv("USERPROFILE", t.TempDir())
	saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{"192.0.2.10": {AllowInsecure: true}}})
	if _, err := runCLI(t, "-c", "192.0.2.10", "session", "open"); err == nil || !strings.Contains(err.Error(), "verified transport") {
		t.Fatalf("err = %v, want a verified transport error", err)
	}
}

func TestExecAppliesAllowInsecurePerHost(t *testing.T) {
	setupExecTestEnv(t)
	saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{
		"192.0.2.10": {AllowInsecure: true},
		"192.0.2.20": {},
		"123456789":  {AllowInsecure: true},
	}})
	args := []string{"--target", "192.0.2.10", "--target", "192.0.2.20", "--target", "123456789"}
	cmd, _, _, _ := newExecTestCmd(t)
	peers, err := selectExecPeersWith(cmd, []string{args[1], args[3], args[5]}, nil, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, peer := range peers {
		if want := peer.ID == "192.0.2.10"; peer.AllowInsecure != want {
			t.Errorf("%s: AllowInsecure = %v, want %v", peer.ID, peer.AllowInsecure, want)
		}
	}

	cmd, rest, _, _ := newExecTestCmd(t, append([]string{"--policy", writePolicyFile(t, `{"version":1}`)}, append(args, "--", "true")...)...)
	err = runExecWith(cmd, rest, func(context.Context, execDialBase, execPeer, string, string, time.Duration) execHostResult {
		t.Error("executor must not run when policy denies an insecure peer")
		return execHostResult{}
	})
	if !isPolicyError(err) {
		t.Fatalf("err = %v, want a policy denial", err)
	}
}
