package hbb

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func captureDebug(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	defer func() { os.Stderr = old }()
	fn()
	os.Stderr = old
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func assertNoDebugCanaries(t *testing.T, debug, context string, canaries []string) {
	t.Helper()
	if !strings.Contains(debug, "hbb debug:") {
		t.Fatalf("%s produced no debug output: %q", context, debug)
	}
	for _, canary := range canaries {
		if canary != "" && strings.Contains(debug, canary) {
			t.Fatalf("%s debug output leaked canary %q: %q", context, canary, debug)
		}
	}
}

func TestDebugOutputDoesNotLeakRendezvousText(t *testing.T) {
	t.Setenv("RDC_DEBUG", "1")
	password := "debug-password-canary-7q"
	token := "debug-token-canary-8r"
	key := "debug-key-canary-9s"
	otp := "82764019"
	canaries := []string{password, token, key, otp}
	reflection := strings.Join(canaries, " | ")

	t.Run("plaintext punch failure", func(t *testing.T) {
		addr := serveRendezvousReply(t, &pb.RendezvousMessage{
			Union: &pb.RendezvousMessage_PunchHoleResponse{
				PunchHoleResponse: &pb.PunchHoleResponse{
					OtherFailure: "denied " + reflection,
					RelayServer:  "relay " + reflection,
				},
			},
		})
		var punchErr error
		out := captureDebug(t, func() {
			_, punchErr = punch(addr, "123456789", key, "", true, pb.ConnType_DEFAULT_CONN, time.Second)
		})
		if punchErr == nil {
			t.Fatal("punch failure accepted")
		}
		assertNoDebugCanaries(t, out, "plaintext punch failure", canaries)
	})

	t.Run("relay text", func(t *testing.T) {
		addr := serveRendezvousReply(t, &pb.RendezvousMessage{
			Union: &pb.RendezvousMessage_RelayResponse{
				RelayResponse: &pb.RelayResponse{
					RelayServer: "relay-" + reflection + "\x1b[2J",
					Uuid:        "relay-uuid",
				},
			},
		})
		var connectErr error
		out := captureDebug(t, func() {
			_, connectErr = Connect(DialOpts{
				Server:     addr,
				PeerID:     "123456789",
				Password:   password,
				Key:        key,
				OTP:        otp,
				ForceRelay: true,
				Timeout:    time.Second,
			})
		})
		if connectErr == nil {
			t.Fatal("relay with invalid address accepted")
		}
		assertNoDebugCanaries(t, out, "relay text", canaries)
	})

	t.Run("secure punch failure", func(t *testing.T) {
		serverPub, serverPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		serverDone := make(chan struct{})
		go func() {
			defer close(serverDone)
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			kp, err := GenerateKeyPair()
			if err != nil {
				return
			}
			sig := ed25519.Sign(serverPriv, kp.Pub)
			blob := append(sig, kp.Pub...)
			if err := writeRendezvousMessage(conn, &pb.RendezvousMessage{
				Union: &pb.RendezvousMessage_KeyExchange{
					KeyExchange: &pb.KeyExchange{Keys: [][]byte{blob}},
				},
			}); err != nil {
				return
			}
			msg, err := readRendezvousMessage(conn)
			if err != nil {
				return
			}
			ke := msg.GetKeyExchange()
			if ke == nil || len(ke.GetKeys()) != 2 {
				return
			}
			key32, err := DecryptSymmetricKey(ke.GetKeys()[1], ke.GetKeys()[0], kp.Priv)
			if err != nil {
				return
			}
			sc := NewSecureConn(conn)
			sc.SetKey(key32)
			msg, err = readRendezvousSecure(sc)
			if err != nil || msg.GetPunchHoleRequest() == nil {
				return
			}
			_ = writeRendezvousSecure(sc, &pb.RendezvousMessage{
				Union: &pb.RendezvousMessage_PunchHoleResponse{
					PunchHoleResponse: &pb.PunchHoleResponse{
						OtherFailure: "denied " + reflection,
						RelayServer:  "relay " + reflection,
					},
				},
			})
		}()

		var connectErr error
		out := captureDebug(t, func() {
			_, connectErr = Connect(DialOpts{
				Server:     ln.Addr().String(),
				PeerID:     "123456789",
				Password:   password,
				Token:      token,
				Key:        base64.StdEncoding.EncodeToString(serverPub),
				OTP:        otp,
				ForceRelay: true,
				Timeout:    2 * time.Second,
			})
		})
		if connectErr == nil {
			t.Fatal("secure punch failure accepted")
		}
		assertNoDebugCanaries(t, out, "secure punch failure", canaries)
		select {
		case <-serverDone:
		case <-time.After(2 * time.Second):
			t.Fatal("secure rendezvous server did not stop")
		}
	})
}
