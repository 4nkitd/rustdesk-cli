package hbb

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func withTransferIdleFloor(t *testing.T, d time.Duration) {
	t.Helper()
	previous := transferIdleFloor
	transferIdleFloor = d
	t.Cleanup(func() { transferIdleFloor = previous })
}

// RustDesk on Linux and macOS lists a recursive download inside its
// connection loop and sends nothing until it is done. That pause can exceed
// --timeout; it must not abort a transfer the official client would finish.
func TestReceiveToleratesSilentListingWithinIdleFloor(t *testing.T) {
	withTransferIdleFloor(t, 3*time.Second)
	content := []byte("payload after a long listing")
	opts, done := setupFileTestEnv(t, "1.4.1", func(sc *SecureConn) {
		msg, err := readProtoMessage(sc)
		if err != nil {
			return
		}
		id := msg.GetFileAction().GetSend().GetId()
		time.Sleep(time.Second)
		file := func(r *pb.FileResponse) {
			_ = writeProtoMessage(sc, &pb.Message{Union: &pb.Message_FileResponse{FileResponse: r}})
		}
		file(&pb.FileResponse{Union: &pb.FileResponse_Dir{Dir: &pb.FileDirectory{Id: id, Entries: []*pb.FileEntry{
			{Name: "slow.txt", Size: uint64(len(content)), EntryType: pb.FileType_File},
		}}}})
		file(&pb.FileResponse{Union: &pb.FileResponse_Digest{Digest: &pb.FileTransferDigest{Id: id, FileSize: uint64(len(content))}}})
		if _, err := readProtoMessage(sc); err != nil {
			return
		}
		file(&pb.FileResponse{Union: &pb.FileResponse_Block{Block: &pb.FileTransferBlock{Id: id, Data: content}}})
		file(&pb.FileResponse{Union: &pb.FileResponse_Done{Done: &pb.FileTransferDone{Id: id}}})
	})
	opts.Timeout = 300 * time.Millisecond

	ft, err := NewFileTransfer(opts, "/remote")
	if err != nil {
		t.Fatalf("NewFileTransfer: %v", err)
	}
	defer ft.Close()
	dest := filepath.Join(t.TempDir(), "slow.txt")
	if err := ft.Receive("/remote/slow.txt", dest, nil); err != nil {
		t.Fatalf("a one-second listing pause aborted the download: %v", err)
	}
	if got, err := os.ReadFile(dest); err != nil || string(got) != string(content) {
		t.Fatalf("downloaded %q, %v; want %q", got, err, content)
	}
	<-done
}

// Login clears the connection deadline on success, so every loop that keeps
// reading afterwards has to bound itself. A peer that completes login and then
// stops talking must not hang the transfer forever.
func TestReceiveBoundsSilentPeer(t *testing.T) {
	withTransferIdleFloor(t, 500*time.Millisecond)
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
	withTransferIdleFloor(t, 500*time.Millisecond)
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
