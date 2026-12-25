package hbb

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func incompressibleTestBlock(size int) []byte {
	out := make([]byte, size)
	var counter [8]byte
	h := sha256.New()
	for off, i := 0, uint64(0); off < size; i++ {
		binary.LittleEndian.PutUint64(counter[:], i)
		h.Reset()
		h.Write([]byte("incompressible-test-block"))
		h.Write(counter[:])
		off += copy(out[off:], h.Sum(nil))
	}
	return out
}

func TestUploadAdaptiveCompressionProbesAfterIncompressibleBlock(t *testing.T) {
	first := incompressibleTestBlock(fileBlockSize)
	second := bytes.Repeat([]byte("compressible text repeated "), fileBlockSize/27+1)[:fileBlockSize]
	third := []byte(strings.Repeat("after the first block ", 100))
	content := append(append(append([]byte(nil), first...), second...), third...)
	path := filepath.Join(t.TempDir(), "mixed.bin")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}

	var blocks []bool
	var received []byte
	opts, done := setupFileTestEnv(t, "1.4.9", func(sc *SecureConn) {
		expectCreateDir(t, sc, "/remote")
		msg, err := readProtoMessage(sc)
		if err != nil {
			t.Error(err)
			return
		}
		req := msg.GetFileAction().GetReceive()
		if req == nil {
			t.Error("missing receive request")
			return
		}
		msg, err = readProtoMessage(sc)
		if err != nil {
			t.Error(err)
			return
		}
		if msg.GetFileResponse().GetDigest() == nil {
			t.Error("missing initial digest request")
			return
		}
		if err := writeProtoMessage(sc, &pb.Message{Union: &pb.Message_FileAction{FileAction: &pb.FileAction{
			Union: &pb.FileAction_SendConfirm{SendConfirm: &pb.FileTransferSendConfirmRequest{
				Id: req.GetId(), FileNum: 0, Union: &pb.FileTransferSendConfirmRequest_OffsetBlk{OffsetBlk: 0},
			}},
		}}}); err != nil {
			t.Error(err)
			return
		}
		for {
			msg, err := readProtoMessage(sc)
			if err != nil {
				t.Error(err)
				return
			}
			fr := msg.GetFileResponse()
			if fr == nil {
				continue
			}
			if block := fr.GetBlock(); block != nil {
				data := block.GetData()
				blocks = append(blocks, block.GetCompressed())
				if block.GetCompressed() {
					data, err = zstdDec.DecodeAll(data, nil)
					if err != nil {
						t.Error(err)
						return
					}
				}
				received = append(received, data...)
			}
			if d := fr.GetDone(); d != nil {
				if err := writeProtoMessage(sc, &pb.Message{Union: &pb.Message_FileResponse{FileResponse: &pb.FileResponse{
					Union: &pb.FileResponse_Done{Done: &pb.FileTransferDone{Id: d.GetId(), FileNum: d.GetFileNum()}},
				}}}); err != nil {
					t.Error(err)
				}
				serveUploadListing(t, sc, "/remote", req.Files...)
				return
			}
		}
	})

	ft, err := NewFileTransfer(opts, "/remote")
	if err != nil {
		t.Fatal(err)
	}
	defer ft.Close()
	if err := ft.Send(path, "/remote", false, nil); err != nil {
		t.Fatal(err)
	}
	<-done
	if len(blocks) != 3 {
		t.Fatalf("got %d blocks, want 3", len(blocks))
	}
	if blocks[0] {
		t.Fatal("incompressible first block was compressed")
	}
	if !blocks[1] || !blocks[2] {
		t.Fatalf("compressible blocks after the incompressible block were not re-probed: %v", blocks)
	}
	if !bytes.Equal(received, content) {
		t.Fatalf("uploaded bytes differ: got %d, want %d", len(received), len(content))
	}
}

func TestUploadAdaptiveCompressionKeepsCompressibleTextCompressed(t *testing.T) {
	content := []byte(strings.Repeat("compressible text line\n", (3*fileBlockSize)/24+10))
	path := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}

	var blocks int
	var compressedCount int
	var received []byte
	opts, done := setupFileTestEnv(t, "1.4.9", func(sc *SecureConn) {
		expectCreateDir(t, sc, "/remote")
		msg, err := readProtoMessage(sc)
		if err != nil {
			t.Error(err)
			return
		}
		req := msg.GetFileAction().GetReceive()
		if req == nil {
			t.Error("missing receive request")
			return
		}
		msg, err = readProtoMessage(sc)
		if err != nil {
			t.Error(err)
			return
		}
		if msg.GetFileResponse().GetDigest() == nil {
			t.Error("missing initial digest request")
			return
		}
		if err := writeProtoMessage(sc, &pb.Message{Union: &pb.Message_FileAction{FileAction: &pb.FileAction{
			Union: &pb.FileAction_SendConfirm{SendConfirm: &pb.FileTransferSendConfirmRequest{
				Id: req.GetId(), FileNum: 0, Union: &pb.FileTransferSendConfirmRequest_OffsetBlk{OffsetBlk: 0},
			}},
		}}}); err != nil {
			t.Error(err)
			return
		}
		for {
			msg, err := readProtoMessage(sc)
			if err != nil {
				t.Error(err)
				return
			}
			fr := msg.GetFileResponse()
			if fr == nil {
				continue
			}
			if block := fr.GetBlock(); block != nil {
				blocks++
				data := block.GetData()
				if block.GetCompressed() {
					compressedCount++
					plain, err := zstdDec.DecodeAll(data, nil)
					if err != nil {
						t.Error(err)
						return
					}
					if len(data) >= len(plain) {
						t.Errorf("compressed block %d is not smaller: %d >= %d", blocks-1, len(data), len(plain))
					}
					data = plain
				}
				received = append(received, data...)
			}
			if d := fr.GetDone(); d != nil {
				if err := writeProtoMessage(sc, &pb.Message{Union: &pb.Message_FileResponse{FileResponse: &pb.FileResponse{
					Union: &pb.FileResponse_Done{Done: &pb.FileTransferDone{Id: d.GetId(), FileNum: d.GetFileNum()}},
				}}}); err != nil {
					t.Error(err)
				}
				serveUploadListing(t, sc, "/remote", req.Files...)
				return
			}
		}
	})

	ft, err := NewFileTransfer(opts, "/remote")
	if err != nil {
		t.Fatal(err)
	}
	defer ft.Close()
	if err := ft.Send(path, "/remote", false, nil); err != nil {
		t.Fatal(err)
	}
	<-done
	wantBlocks := (len(content) + fileBlockSize - 1) / fileBlockSize
	if blocks != wantBlocks || compressedCount != blocks {
		t.Fatalf("blocks=%d compressed=%d, want %d compressed", blocks, compressedCount, wantBlocks)
	}
	if !bytes.Equal(received, content) {
		t.Fatalf("uploaded bytes differ: got %d, want %d", len(received), len(content))
	}
}

func TestDownloadMultipleCompressedBlocksRoundTrip(t *testing.T) {
	content := []byte(strings.Repeat("downloaded compressed payload ", 5000))
	chunks := [][]byte{
		content[:fileBlockSize],
		content[fileBlockSize : 2*fileBlockSize],
		content[2*fileBlockSize:],
	}
	dest := filepath.Join(t.TempDir(), "compressed.txt")

	opts, done := setupFileTestEnv(t, "1.4.1", func(sc *SecureConn) {
		msg, err := readProtoMessage(sc)
		if err != nil {
			t.Error(err)
			return
		}
		req := msg.GetFileAction().GetSend()
		if req == nil {
			t.Error("missing send request")
			return
		}
		id := req.GetId()
		if err := writeProtoMessage(sc, &pb.Message{Union: &pb.Message_FileResponse{FileResponse: &pb.FileResponse{
			Union: &pb.FileResponse_Dir{Dir: &pb.FileDirectory{Id: id, Entries: []*pb.FileEntry{
				{Name: "compressed.txt", Size: uint64(len(content)), EntryType: pb.FileType_File},
			}}},
		}}}); err != nil {
			t.Error(err)
			return
		}
		if err := writeProtoMessage(sc, &pb.Message{Union: &pb.Message_FileResponse{FileResponse: &pb.FileResponse{
			Union: &pb.FileResponse_Digest{Digest: &pb.FileTransferDigest{
				Id: id, FileNum: 0, FileSize: uint64(len(content)),
			}},
		}}}); err != nil {
			t.Error(err)
			return
		}
		msg, err = readProtoMessage(sc)
		if err != nil {
			t.Error(err)
			return
		}
		if msg.GetFileAction().GetSendConfirm() == nil {
			t.Error("missing send confirm")
			return
		}
		for _, chunk := range chunks {
			enc := zstdEnc.EncodeAll(chunk, nil)
			if err := writeProtoMessage(sc, &pb.Message{Union: &pb.Message_FileResponse{FileResponse: &pb.FileResponse{
				Union: &pb.FileResponse_Block{Block: &pb.FileTransferBlock{
					Id: id, FileNum: 0, Data: enc, Compressed: true,
				}},
			}}}); err != nil {
				t.Error(err)
				return
			}
		}
		if err := writeProtoMessage(sc, &pb.Message{Union: &pb.Message_FileResponse{FileResponse: &pb.FileResponse{
			Union: &pb.FileResponse_Done{Done: &pb.FileTransferDone{Id: id, FileNum: 0}},
		}}}); err != nil {
			t.Error(err)
		}
	})

	ft, err := NewFileTransfer(opts, ".")
	if err != nil {
		t.Fatal(err)
	}
	defer ft.Close()
	if err := ft.Receive("/remote/compressed.txt", dest, nil); err != nil {
		t.Fatal(err)
	}
	<-done
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("downloaded bytes differ: got %d, want %d", len(got), len(content))
	}
}
