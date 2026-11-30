package hbb

import (
	"testing"

	"google.golang.org/protobuf/proto"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func seedPeerMessages(f *testing.F) {
	f.Helper()
	msgs := []*pb.Message{
		{},
		{Union: &pb.Message_Hash{Hash: &pb.Hash{Salt: "salt", Challenge: "challenge"}}},
		{Union: &pb.Message_TestDelay{TestDelay: &pb.TestDelay{Time: 1, FromClient: true}}},
		{Union: &pb.Message_Misc{Misc: &pb.Misc{Union: &pb.Misc_CloseReason{CloseReason: "bye"}}}},
		{Union: &pb.Message_SignedId{SignedId: &pb.SignedId{Id: []byte("not-a-signature")}}},
		{Union: &pb.Message_FileResponse{FileResponse: &pb.FileResponse{
			Union: &pb.FileResponse_Dir{Dir: &pb.FileDirectory{
				Id:   1,
				Path: "/tmp",
				Entries: []*pb.FileEntry{
					{Name: "a", EntryType: pb.FileType_File, Size: 10},
					{Name: "b", EntryType: pb.FileType_Dir},
				},
			}},
		}}},
		{Union: &pb.Message_LoginResponse{LoginResponse: &pb.LoginResponse{
			Union: &pb.LoginResponse_PeerInfo{PeerInfo: &pb.PeerInfo{
				Username: "u", Hostname: "h", Platform: "Linux", Version: "1.4.1",
			}},
		}}},
	}
	for _, m := range msgs {
		raw, err := proto.Marshal(m)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Add([]byte(nil))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
}

// decodePeerMessage runs the budget scanner over bytes supplied by the peer
// before any field is trusted. It must stay total: no panic, no unbounded
// recursion, and no allocation blow-up on malformed input.
func FuzzDecodePeerMessage(f *testing.F) {
	seedPeerMessages(f)

	f.Fuzz(func(t *testing.T, data []byte) {
		msg := &pb.Message{}
		if err := decodePeerMessage(data, msg); err != nil {
			return
		}
		// A message that passed the budget scan must be re-marshalable and
		// must survive a second decode without changing verdict.
		raw, err := proto.Marshal(msg)
		if err != nil {
			t.Fatalf("accepted message failed to re-marshal: %v", err)
		}
		again := &pb.Message{}
		if err := decodePeerMessage(raw, again); err != nil {
			t.Fatalf("re-encoded accepted message was rejected: %v", err)
		}
	})
}

func FuzzDecodeRendezvousMessage(f *testing.F) {
	for _, m := range []*pb.RendezvousMessage{
		{},
		{Union: &pb.RendezvousMessage_PunchHoleResponse{PunchHoleResponse: &pb.PunchHoleResponse{
			SocketAddr: []byte{1, 2, 3, 4, 5, 6},
			Pk:         []byte("pk"),
		}}},
		{Union: &pb.RendezvousMessage_RelayResponse{RelayResponse: &pb.RelayResponse{
			Uuid: "u", RelayServer: "relay.example.com",
		}}},
		{Union: &pb.RendezvousMessage_KeyExchange{KeyExchange: &pb.KeyExchange{
			Keys: [][]byte{make([]byte, 96)},
		}}},
	} {
		raw, err := proto.Marshal(m)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Add([]byte(nil))

	f.Fuzz(func(t *testing.T, data []byte) {
		msg := &pb.RendezvousMessage{}
		if err := decodeRendezvousMessage(data, msg); err != nil {
			return
		}
		if ph := msg.GetPunchHoleResponse(); ph != nil {
			// Addresses from an accepted message flow straight into DecodeAddr.
			_ = DecodeAddr(ph.GetSocketAddr())
		}
	})
}

// The frame codec sits in front of every decoder, so it must never panic or
// report a frame longer than the buffer it came from.
func FuzzDecodeFrame(f *testing.F) {
	f.Add([]byte(nil))
	f.Add([]byte{0})
	f.Add([]byte{0x04, 'a'})
	f.Add(Encode([]byte("hello")))
	f.Add(Encode(make([]byte, 5000)))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})

	f.Fuzz(func(t *testing.T, data []byte) {
		src := append([]byte(nil), data...)
		codec := BytesCodec{maxPacketLength: maxFramePayloadLength}
		for i := 0; i < 64; i++ {
			before := len(src)
			frame, ok, err := codec.decodeFrame(&src)
			if err != nil {
				return
			}
			if !ok {
				return
			}
			if len(frame) > before {
				t.Fatalf("frame length %d exceeds its %d-byte source", len(frame), before)
			}
			if len(src) >= before {
				t.Fatalf("decodeFrame did not consume input: %d -> %d", before, len(src))
			}
		}
	})
}
