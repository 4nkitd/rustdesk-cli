package hbb

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func TestWindowsUploadPlacement(t *testing.T) {
	for _, tc := range []struct {
		mode, dst, name string
		ok              bool
	}{
		{"exact", `C:\batch\example.py`, "example.py", true},
		{"rename", `C:/batch/新 example.py`, "新 example.py", true},
		{"directory", `C:\batch\`, "example.py", true},
		{"empty", `C:/batch`, "example.py", true},
		{"collision", `C:/batch/`, "example.py", false},
		{"stale", `C:/batch`, "example.py", false},
		{"leftover", `C:/batch`, "example.py", false},
		{"mismatch", `C:/batch`, "example.py", false},
		{"short", `C:/batch`, "example.py", false},
		{"recursive", `C:/batch`, "example.py", true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			ft, peer := uploadContainmentEncryptedPair(t, 2*time.Second)
			ft.conn.peerInfo = &pb.PeerInfo{Platform: "Windows"}
			ft.policy = TransferPolicy{Existing: "overwrite", Verify: true}
			src := filepath.Join(t.TempDir(), "example.py")
			data := []byte("fixture")
			if tc.mode == "empty" {
				data = nil
			}
			if err := os.WriteFile(src, data, 0600); err != nil {
				t.Fatal(err)
			}
			if tc.mode == "recursive" {
				src = filepath.Dir(src)
				if err := os.WriteFile(filepath.Join(src, "z"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			go func() { done <- ft.Send(src, tc.dst, true, nil); ft.Close() }()
			resumeResponse(peer, &pb.FileResponse{Union: &pb.FileResponse_Dir{Dir: &pb.FileDirectory{Path: "C:/batch", Entries: []*pb.FileEntry{{Name: tc.name, EntryType: pb.FileType_Dir}}}}})
			serveUploadListing(t, peer, "C:/", &pb.FileEntry{Name: "batch", EntryType: pb.FileType_Dir})
			var existing []*pb.FileEntry
			switch tc.mode {
			case "collision":
				existing = []*pb.FileEntry{{Name: tc.name, EntryType: pb.FileType_Dir}}
			case "stale":
				existing = []*pb.FileEntry{{Name: tc.name + ".download", EntryType: pb.FileType_File}}
			}
			serveUploadListing(t, peer, "C:/batch", existing...)
			read := func() *pb.Message {
				m, err := readProtoMessage(peer)
				if err != nil {
					t.Fatal(err)
				}
				return m
			}
			if existing != nil {
				if m, _ := readProtoMessage(peer); m != nil {
					t.Fatal("mutation after conflict")
				}
			} else {
				req := read().GetFileAction().GetReceive()
				if req.GetPath() != "C:/batch" || len(req.Files) == 0 || req.Files[0].Name != tc.name {
					t.Fatalf("bad receive: %v", req)
				}
				for range req.Files {
					if read().GetFileResponse().GetBlock() == nil {
						t.Fatal("missing block")
					}
				}
				ack := read().GetFileResponse()
				if ack.GetDone() == nil {
					t.Fatal("missing done")
				}
				resumeResponse(peer, ack)
				if tc.mode == "leftover" {
					req.Files[0].Name += ".download"
				}
				serveUploadListing(t, peer, "C:/batch", req.Files...)
				if tc.mode != "leftover" {
					for _, f := range req.Files {
						get := read().GetFileAction().GetSend()
						if get.GetPath() != "C:/batch/"+f.Name {
							t.Fatal(get)
						}
						resumeResponse(peer, &pb.FileResponse{Union: &pb.FileResponse_Dir{Dir: &pb.FileDirectory{Id: get.Id, Entries: []*pb.FileEntry{{EntryType: pb.FileType_File, Size: f.Size}}}}})
						b := data[:f.Size]
						if tc.mode == "short" {
							b = b[:1]
						}
						if tc.mode == "mismatch" {
							b = []byte("changed")
						}
						resumeResponse(peer, &pb.FileResponse{Union: &pb.FileResponse_Block{Block: &pb.FileTransferBlock{Id: get.Id, Data: b}}})
						resumeResponse(peer, &pb.FileResponse{Union: &pb.FileResponse_Done{Done: &pb.FileTransferDone{Id: get.Id, FileNum: 1}}})
					}
				}
			}
			if err := <-done; (err == nil) != tc.ok {
				t.Fatalf("unexpected outcome: %v", err)
			}
			if tc.ok && (len(ft.Results) == 0 || ft.Results[0].Path != "C:/batch/"+tc.name || ft.Results[0].Verification != "sha256_readback") {
				t.Fatal(ft.Results)
			}
		})
	}
}

func TestConsecutiveUploadsConsumeLoginOnce(t *testing.T) {
	ft, peer := uploadContainmentEncryptedPair(t, time.Second)
	src := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(src, []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	resumeResponse(peer, &pb.FileResponse{Union: &pb.FileResponse_Dir{Dir: &pb.FileDirectory{Path: "/home"}}})
	for range 2 {
		done := make(chan error, 1)
		go func() { done <- ft.Send(src, "/file", false, nil) }()
		serveUploadListing(t, peer, "/")
		req, err := readProtoMessage(peer)
		if err != nil {
			t.Fatal(err)
		}
		block, err := readProtoMessage(peer)
		if err != nil || block.GetFileResponse().GetBlock() == nil {
			t.Fatal("missing block")
		}
		ack, err := readProtoMessage(peer)
		if err != nil {
			t.Fatal(err)
		}
		resumeResponse(peer, ack.GetFileResponse())
		serveUploadListing(t, peer, "/", req.GetFileAction().GetReceive().Files...)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}
