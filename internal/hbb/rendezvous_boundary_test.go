package hbb

import (
	"net"
	"strings"
	"testing"
	"time"
	"unicode"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

// Rendezvous text arrives before any peer authenticates, and without a token
// the stream is plaintext TCP, so anyone on the path can choose it.
const rendezvousBoundaryHostile = "\x1b]0;owned\x07\x1b[2Jrefused"

func serveRendezvousReply(t *testing.T, reply *pb.RendezvousMessage) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := readRendezvousMessage(conn); err == nil {
					_ = writeRendezvousMessage(conn, reply)
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func requireRendezvousBoundary(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("hostile rendezvous reply produced no error")
	}
	text := err.Error()
	if strings.IndexFunc(text, unicode.IsControl) >= 0 {
		t.Errorf("error carries server control characters: %q", text)
	}
	if !strings.Contains(text, "refused") {
		t.Errorf("error lost the server's printable reason: %q", text)
	}
}

func TestRendezvousTextBoundary(t *testing.T) {
	punchFailure := &pb.RendezvousMessage{Union: &pb.RendezvousMessage_PunchHoleResponse{
		PunchHoleResponse: &pb.PunchHoleResponse{OtherFailure: rendezvousBoundaryHostile},
	}}
	relayRefusal := &pb.RendezvousMessage{Union: &pb.RendezvousMessage_RelayResponse{
		RelayResponse: &pb.RelayResponse{RefuseReason: rendezvousBoundaryHostile},
	}}

	t.Run("punch other failure", func(t *testing.T) {
		_, err := punch(serveRendezvousReply(t, punchFailure), "123456789", "", "", true, pb.ConnType_DEFAULT_CONN, time.Second)
		requireRendezvousBoundary(t, err)
	})
	t.Run("punch relay refusal", func(t *testing.T) {
		_, err := punch(serveRendezvousReply(t, relayRefusal), "123456789", "", "", true, pb.ConnType_DEFAULT_CONN, time.Second)
		requireRendezvousBoundary(t, err)
	})
	t.Run("relay request refusal", func(t *testing.T) {
		_, _, _, err := requestRelayViaRendezvous(serveRendezvousReply(t, relayRefusal), "123456789", "", "", "", false, time.Second)
		requireRendezvousBoundary(t, err)
	})
}

func TestSanitizePeerTextRedactsGivenSecrets(t *testing.T) {
	got := sanitizePeerText("\x1b[31mtoken=rendezvous-token\x1b[0m", "rendezvous-token", "")
	if got != "[31mtoken=[redacted][0m" {
		t.Fatalf("sanitizePeerText = %q", got)
	}
}

// The relay address comes from the rendezvous reply and ends up in dial
// errors verbatim. It must be rejected before it can reach stderr.
func TestConnectRelayRejectsUnprintableAddress(t *testing.T) {
	for _, addr := range []string{"\x1b]0;owned\x07relay.example", "[::1%\x1b]0;owned\x07]:1", "relay.example\n"} {
		_, err := connectRelay(addr, "123456789", "uuid", "", pb.ConnType_DEFAULT_CONN, 200*time.Millisecond)
		if err == nil {
			t.Fatalf("connectRelay(%q) succeeded", addr)
		}
		if strings.IndexFunc(err.Error(), unicode.IsControl) >= 0 {
			t.Errorf("error carries server control characters: %q", err)
		}
	}
}

// A reason made only of control characters sanitises to "". Returned as an
// error it would print a blank line and leave the operator nothing to go on.
func TestUnprintablePeerReasonIsNotBlank(t *testing.T) {
	for name, err := range map[string]error{
		"peer error":   (&Conn{}).PeerError("\x1b\x07"),
		"server error": peerReason("\x1b\x07\x00", "token"),
	} {
		if strings.TrimSpace(err.Error()) == "" {
			t.Errorf("%s printed as a blank line", name)
		}
	}
}
