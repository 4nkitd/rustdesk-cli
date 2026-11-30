package hbb

import (
	"net"
	"path/filepath"
	"testing"
	"time"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

// Login clears the connection deadline on success, so every loop that keeps
// reading afterwards has to bound itself. A peer that completes login and then
// stops talking must not hang the transfer forever.
func TestReceiveBoundsSilentPeer(t *testing.T) {
	silent := make(chan struct{})
	t.Cleanup(func() { close(silent) })
	opts, _ := setupFileTestEnv(t, "1.4.1", func(sc *SecureConn) {
		if _, err := readProtoMessage(sc); err != nil {
			return
		}
		<-silent
	})
	opts.Timeout = 500 * time.Millisecond

	ft, err := NewFileTransfer(opts, "/remote")
	if err != nil {
		t.Fatalf("NewFileTransfer: %v", err)
	}
	defer ft.Close()

	result := make(chan error, 1)
	go func() { result <- ft.Receive("/remote/file", filepath.Join(t.TempDir(), "file"), nil) }()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("Receive succeeded against a peer that sent nothing")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Receive never bounded a silent peer")
	}
}

func TestReadAllFilesListBoundsSilentPeer(t *testing.T) {
	silent := make(chan struct{})
	t.Cleanup(func() { close(silent) })
	opts, _ := setupFileTestEnv(t, "1.4.1", func(sc *SecureConn) {
		if _, err := readProtoMessage(sc); err != nil {
			return
		}
		<-silent
	})
	opts.Timeout = 500 * time.Millisecond

	result := make(chan error, 1)
	go func() {
		_, err := ReadAllFilesList(opts, "/remote")
		result <- err
	}()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("ReadAllFilesList succeeded against a peer that sent nothing")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadAllFilesList never bounded a silent peer")
	}
}

// A peer that stops reading must not block the download loop's keepalive
// reply. net.Pipe has no buffering, so the reply blocks at once and only the
// write deadline can end it; over TCP the socket buffers absorb it and the
// read deadline would end the test instead, proving nothing about the write.
func TestReceiveBoundsUnreadKeepaliveReply(t *testing.T) {
	client, peer := net.Pipe()
	t.Cleanup(func() { client.Close(); peer.Close() })
	ft := &FileTransfer{conn: &Conn{sc: NewSecureConn(client), opts: DialOpts{Timeout: 300 * time.Millisecond}}, nextID: 1}
	go func() {
		sc := NewSecureConn(peer)
		if _, err := readProtoMessage(sc); err != nil {
			return
		}
		_ = writeProtoMessage(sc, &pb.Message{Union: &pb.Message_TestDelay{TestDelay: &pb.TestDelay{Time: 1}}})
	}()

	result := make(chan error, 1)
	go func() { result <- ft.Receive("/remote/file", filepath.Join(t.TempDir(), "file"), nil) }()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("Receive succeeded against a peer that stopped reading")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Receive never bounded a keepalive reply the peer would not read")
	}
}
