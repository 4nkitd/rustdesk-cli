package hbb

import (
	"net"
	"strings"
	"testing"
	"time"
	"unicode"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

const terminalBoundarySecret = "terminal-boundary-password"

// A peer controls every string it sends. Printed raw, an OSC or CSI sequence
// rewrites the operator's terminal and an echoed credential lands in logs.
var terminalBoundaryHostile = "\x1b]0;owned\x07\x1b[2J" + terminalBoundarySecret

func requireTerminalBoundary(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("hostile peer text produced no error")
	}
	text := err.Error()
	if strings.IndexFunc(text, unicode.IsControl) >= 0 {
		t.Errorf("error carries peer control characters: %q", text)
	}
	if strings.Contains(text, terminalBoundarySecret) {
		t.Errorf("error repeats the submitted password: %q", text)
	}
}

func terminalBoundaryPipe(t *testing.T) (*Conn, *Conn) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	local := &Conn{sc: NewSecureConn(client), opts: DialOpts{Password: terminalBoundarySecret, Timeout: 2 * time.Second}}
	return local, &Conn{sc: NewSecureConn(server)}
}

func TestSecretBoundaryTerminalOpen(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply *pb.Message
	}{
		{"open refused", terminalCompletionMessage(&pb.TerminalResponse{Union: &pb.TerminalResponse_Opened{
			Opened: &pb.TerminalOpened{Success: false, Message: terminalBoundaryHostile},
		}})},
		{"open error", terminalCompletionMessage(&pb.TerminalResponse{Union: &pb.TerminalResponse_Error{
			Error: &pb.TerminalError{Message: terminalBoundaryHostile},
		}})},
		{"close reason", secretBoundaryClose(terminalBoundaryHostile)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, peer := terminalBoundaryPipe(t)
			go func() {
				if _, err := peer.Recv(); err == nil {
					_ = peer.Send(tc.reply)
				}
			}()
			_, err := openTerminalOnConn(local, 24, 80)
			requireTerminalBoundary(t, err)
		})
	}
}

func TestSecretBoundaryTerminalRead(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply *pb.Message
	}{
		{"terminal error", terminalCompletionMessage(&pb.TerminalResponse{Union: &pb.TerminalResponse_Error{
			Error: &pb.TerminalError{TerminalId: 42, Message: terminalBoundaryHostile},
		}})},
		{"close reason", secretBoundaryClose(terminalBoundaryHostile)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, peer := terminalBoundaryPipe(t)
			ts := &TerminalSession{conn: local, termID: 42}
			go func() { _ = peer.Send(tc.reply) }()
			_, err := ts.Read(make([]byte, 64))
			requireTerminalBoundary(t, err)
		})
	}
}

func TestSecretBoundaryTerminalUnsupportedVersion(t *testing.T) {
	opts, _ := setupFileTestEnv(t, terminalBoundaryHostile, func(*SecureConn) {})
	opts.Password = terminalBoundarySecret
	ts, err := OpenTerminal(opts, 24, 80)
	if ts != nil {
		ts.Close()
	}
	requireTerminalBoundary(t, err)
}
