package hbb

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func TestDownloadSendsKeepalive(t *testing.T) {
	previous := transferKeepalive
	transferKeepalive = time.Millisecond
	t.Cleanup(func() { transferKeepalive = previous })

	content := bytes.Repeat([]byte("x"), 8)
	keepalives, reechoed := 0, false
	opts, done := setupFileTestEnv(t, "1.4.1", func(sc *SecureConn) {
		msg, err := readProtoMessage(sc)
		if err != nil {
			return
		}
		id := msg.GetFileAction().GetSend().GetId()
		send := func(fr *pb.FileResponse) {
			_ = writeProtoMessage(sc, &pb.Message{Union: &pb.Message_FileResponse{FileResponse: fr}})
		}
		block := func(data []byte) {
			time.Sleep(5 * time.Millisecond)
			send(&pb.FileResponse{Union: &pb.FileResponse_Block{Block: &pb.FileTransferBlock{Id: id, Data: data}}})
		}
		send(&pb.FileResponse{Union: &pb.FileResponse_Dir{Dir: &pb.FileDirectory{Id: id, Entries: []*pb.FileEntry{
			{Name: "slow.bin", Size: uint64(len(content)), EntryType: pb.FileType_File},
		}}}})
		send(&pb.FileResponse{Union: &pb.FileResponse_Digest{Digest: &pb.FileTransferDigest{Id: id, FileSize: uint64(len(content))}}})
		for msg.GetFileAction().GetSendConfirm() == nil {
			if msg, err = readProtoMessage(sc); err != nil {
				return
			}
		}
		for i := 0; i < 4; i++ {
			block(content[i : i+1])
		}
		_ = sc.SetReadDeadline(time.Now().Add(2 * time.Second))
		msg, err = readProtoMessage(sc)
		if err != nil || !msg.GetTestDelay().GetFromClient() {
			return
		}
		keepalives++
		echoed := msg.GetTestDelay().GetTime()
		_ = writeProtoMessage(sc, msg)
		for i := 4; i < len(content); i++ {
			block(content[i : i+1])
		}
		send(&pb.FileResponse{Union: &pb.FileResponse_Done{Done: &pb.FileTransferDone{Id: id}}})
		for {
			if msg, err = readProtoMessage(sc); err != nil {
				return
			}
			if td := msg.GetTestDelay(); td != nil && td.GetTime() == echoed {
				reechoed = true
			}
		}
	})

	ft, err := NewFileTransfer(opts, "/tmp")
	if err != nil {
		t.Fatal(err)
	}
	defer ft.Close()
	dest := filepath.Join(t.TempDir(), "slow.bin")
	err = ft.Receive("/remote/slow.bin", dest, nil)
	ft.Close()
	<-done
	if keepalives == 0 {
		t.Fatal("peer received no keepalive while sending a file")
	}
	if reechoed {
		t.Fatal("client re-echoed its own keepalive")
	}
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(dest); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("got %q, %v", got, err)
	}
}
