package hbb

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func (ft *FileTransfer) verifyReadback(name string, size uint64, want []byte) (err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("verification failed for %q (destination may already exist): %w", name, err)
		}
	}()
	id := ft.nextJobID()
	if err := ft.sendAction(&pb.FileAction{Union: &pb.FileAction_Send{Send: &pb.FileTransferSendRequest{Id: id, Path: name, FileType: pb.FileTransferSendRequest_Generic}}}); err != nil {
		return err
	}
	defer ft.conn.sc.SetReadDeadline(time.Time{})
	var entry *pb.FileEntry
	var n uint64
	sum := sha256.New()
	confirmed := false
	for {
		msg, err := ft.recvTransferMessage()
		if err != nil {
			return err
		}
		if td := msg.GetTestDelay(); td != nil && !td.GetFromClient() {
			if err := ft.sendTransferMessage(msg); err != nil {
				return err
			}
		}
		if msg.GetMisc().GetCloseReason() != "" {
			return errors.New("peer closed during verification")
		}
		fr := msg.GetFileResponse()
		if fr == nil {
			continue
		}
		switch u := fr.GetUnion().(type) {
		case *pb.FileResponse_Dir:
			files := u.Dir.GetEntries()
			if entry != nil || u.Dir.GetId() != id || len(files) != 1 || files[0].GetEntryType() != pb.FileType_File || files[0].GetName() != "" || files[0].GetSize() != size {
				return errors.New("unexpected read-back manifest or size")
			}
			entry = files[0]
		case *pb.FileResponse_Digest:
			d := u.Digest
			if entry == nil || confirmed || n != 0 || d.GetId() != id || d.GetFileNum() != 0 || d.GetIsUpload() || d.GetFileSize() != size || d.GetLastModified() != entry.GetModifiedTime() {
				return errors.New("invalid read-back digest")
			}
			req := &pb.FileTransferSendConfirmRequest{Id: id, Union: &pb.FileTransferSendConfirmRequest_OffsetBlk{OffsetBlk: 0}}
			if err := ft.sendAction(&pb.FileAction{Union: &pb.FileAction_SendConfirm{SendConfirm: req}}); err != nil {
				return err
			}
			confirmed = true
		case *pb.FileResponse_Block:
			b := u.Block
			if entry == nil || b.GetId() != id || b.GetFileNum() != 0 {
				return errors.New("unexpected read-back block")
			}
			data := b.GetData()
			if b.GetCompressed() {
				data, err = zstdDec.DecodeAll(data, nil)
				if err != nil {
					return err
				}
			}
			if uint64(len(data)) > size-n {
				return errors.New("oversized read-back")
			}
			n += uint64(len(data))
			sum.Write(data)
		case *pb.FileResponse_Done:
			if entry == nil || u.Done.GetId() != id || (u.Done.GetFileNum() != 0 && u.Done.GetFileNum() != 1) || n != size {
				return errors.New("incomplete or unmatched read-back")
			}
			if !bytes.Equal(sum.Sum(nil), want) {
				return errors.New("SHA-256 mismatch")
			}
			return nil
		default:
			return errors.New("peer rejected or cannot provide read-back")
		}
	}
}
