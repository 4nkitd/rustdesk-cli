package hbb

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"net/netip"
	"os"
	"testing"
	"time"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

// TestConnectViaDeployedWebSocketRendezvous runs an end-to-end direct
// connection through an external WebSocket rendezvous server (for example the
// Cloudflare Worker in rustdesk-rendezvous-cf). It is opt-in:
//
//	RDC_TEST_WS_SERVER=wss://host/ws/id RDC_TEST_WS_KEY=<base64-pubkey> go test ./internal/hbb -run TestConnectViaDeployedWebSocketRendezvous -v
func TestConnectViaDeployedWebSocketRendezvous(t *testing.T) {
	server := os.Getenv("RDC_TEST_WS_SERVER")
	key := os.Getenv("RDC_TEST_WS_KEY")
	if server == "" || key == "" {
		t.Skip("set RDC_TEST_WS_SERVER and RDC_TEST_WS_KEY to run")
	}
	peerPub, peerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen peer key: %v", err)
	}
	idSuffix := make([]byte, 4)
	if _, err := rand.Read(idSuffix); err != nil {
		t.Fatal(err)
	}
	peerID := "ws-it-" + hex.EncodeToString(idSuffix)
	peerAddr, done := runMockPeer(t, peerPriv, peerID, "hunter2")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	regWS, err := dialWS(ctx, withAddrParam(t, server, *peerAddr), 5*time.Second)
	if err != nil {
		t.Fatalf("dial registration websocket: %v", err)
	}
	defer regWS.Close()
	_ = regWS.SetDeadline(time.Now().Add(5 * time.Second))
	if err := regWS.writeRendezvous(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RegisterPeer{
		RegisterPeer: &pb.RegisterPeer{Id: peerID, Serial: 1},
	}}); err != nil {
		t.Fatalf("write RegisterPeer: %v", err)
	}
	msg, err := regWS.readRendezvous()
	if err != nil {
		t.Fatalf("read RegisterPeerResponse: %v", err)
	}
	if msg.GetRegisterPeerResponse() == nil {
		t.Fatalf("expected RegisterPeerResponse, got %T", msg.GetUnion())
	}
	if msg.GetRegisterPeerResponse().GetRequestPk() {
		uuid := make([]byte, 16)
		if _, err := rand.Read(uuid); err != nil {
			t.Fatal(err)
		}
		if err := regWS.writeRendezvous(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RegisterPk{
			RegisterPk: &pb.RegisterPk{Id: peerID, Uuid: uuid, Pk: peerPub},
		}}); err != nil {
			t.Fatalf("write RegisterPk: %v", err)
		}
		msg, err = regWS.readRendezvous()
		if err != nil {
			t.Fatalf("read RegisterPkResponse: %v", err)
		}
		rk := msg.GetRegisterPkResponse()
		if rk == nil || rk.GetResult() != pb.RegisterPkResponse_OK {
			t.Fatalf("RegisterPkResponse = %v", rk)
		}
	}
	_ = regWS.SetDeadline(time.Time{})

	online, latency, err := QueryOnline(server, []string{peerID, "nobody-here"}, 5*time.Second)
	if err != nil {
		t.Fatalf("QueryOnline: %v", err)
	}
	if !online[peerID] || online["nobody-here"] {
		t.Fatalf("online states = %v, latency=%v", online, latency)
	}

	c, err := Connect(DialOpts{
		Server:   server,
		PeerID:   peerID,
		Password: "hunter2",
		Key:      key,
		ConnType: pb.ConnType_TERMINAL,
		Timeout:  10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Connect via %s: %v", server, err)
	}
	defer c.Close()
	if !c.Direct() {
		t.Fatal("expected a direct connection through the WebSocket rendezvous")
	}
	if _, err := c.Login(LoginTunnel, LoginSpec{Host: "localhost", Port: 22}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	c.SetRaw()
	if _, err := c.WriteRaw([]byte("ws-worker-echo")); err != nil {
		t.Fatalf("WriteRaw: %v", err)
	}
	buf := make([]byte, 64)
	n, err := c.ReadRaw(buf)
	if err != nil || string(buf[:n]) != "ws-worker-echo" {
		t.Fatalf("echo = %q, err=%v", buf[:n], err)
	}
	c.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("mock peer did not finish")
	}
}

func withAddrParam(t *testing.T, server string, addr netip.AddrPort) string {
	t.Helper()
	u, err := parseWSURL(server)
	if err != nil {
		t.Fatalf("parse server url: %v", err)
	}
	q := u.Query()
	q.Set("addr", addr.String())
	u.RawQuery = q.Encode()
	return u.String()
}
