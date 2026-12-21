package hbb

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"testing"
	"time"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func TestConnectContextPreCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	_, err := Connect(DialOpts{
		Server:     "127.0.0.1:1",
		PeerID:     "test-peer",
		ForceRelay: true,
		Timeout:    5 * time.Second,
		Context:    ctx,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Connect error = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Connect took %v with canceled context", elapsed)
	}

	start = time.Now()
	_, err = Connect(DialOpts{
		PeerID:  "127.0.0.1:1",
		Yes:     true,
		Timeout: 5 * time.Second,
		Context: ctx,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("direct Connect error = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("direct Connect took %v with canceled context", elapsed)
	}
}

func TestConnectContextCancelDuringRendezvous(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan struct{})
	serverDone := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := readRendezvousMessage(conn); err != nil {
			serverDone <- err
			return
		}
		close(accepted)
		var b [1]byte
		_, err = conn.Read(b[:])
		serverDone <- err
	}()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := Connect(DialOpts{
			Server:     ln.Addr().String(),
			PeerID:     "test-peer",
			ForceRelay: true,
			Timeout:    5 * time.Second,
			Context:    ctx,
		})
		done <- err
	}()

	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("rendezvous request did not arrive")
	}
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Connect error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Connect did not unblock on context cancel")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Connect unblocked after %v", elapsed)
	}
	select {
	case err := <-serverDone:
		if err == nil {
			t.Fatal("rendezvous connection stayed open after context cancel")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not close the rendezvous connection")
	}
}

func TestConnectRelayContextCancelDuringHandshake(t *testing.T) {
	serverPub, serverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signedPeer := mustSignIDPk(t, serverPriv, "test-peer", peerPub)

	rv, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rv.Close()
	relay, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	go func() {
		for {
			conn, err := rv.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				msg, err := readRendezvousMessage(conn)
				if err != nil || msg.GetPunchHoleRequest() == nil {
					return
				}
				_ = writeRendezvousMessage(conn, &pb.RendezvousMessage{
					Union: &pb.RendezvousMessage_RelayResponse{
						RelayResponse: &pb.RelayResponse{
							RelayServer: relay.Addr().String(),
							Uuid:        "relay-uuid",
							Union:       &pb.RelayResponse_Pk{Pk: signedPeer},
						},
					},
				})
			}(conn)
		}
	}()

	relayAccepted := make(chan struct{})
	relayDone := make(chan error, 1)
	go func() {
		conn, err := relay.Accept()
		if err != nil {
			relayDone <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := readRendezvousMessage(conn); err != nil {
			relayDone <- err
			return
		}
		close(relayAccepted)
		var b [1]byte
		_, err = conn.Read(b[:])
		relayDone <- err
	}()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := Connect(DialOpts{
			Server:     rv.Addr().String(),
			PeerID:     "test-peer",
			Key:        base64.StdEncoding.EncodeToString(serverPub),
			ForceRelay: true,
			Timeout:    5 * time.Second,
			Context:    ctx,
		})
		done <- err
	}()

	select {
	case <-relayAccepted:
	case <-time.After(2 * time.Second):
		t.Fatal("relay request did not arrive")
	}
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Connect error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Connect handshake did not unblock on context cancel")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Connect handshake unblocked after %v", elapsed)
	}
	select {
	case err := <-relayDone:
		if err == nil {
			t.Fatal("relay connection stayed open after context cancel")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not close the relay connection")
	}
}

func TestNATTypeContextCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan struct{})
	serverDone := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := readRendezvousMessage(conn); err != nil {
			serverDone <- err
			return
		}
		close(accepted)
		var b [1]byte
		_, err = conn.Read(b[:])
		serverDone <- err
	}()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := testNATTypeContext(ctx, ln.Addr().String(), 5*time.Second)
		done <- err
	}()
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("NAT probe did not arrive")
	}
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("NAT probe error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("NAT probe did not unblock on context cancel")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("NAT probe unblocked after %v", elapsed)
	}
	select {
	case err := <-serverDone:
		if err == nil {
			t.Fatal("NAT probe connection stayed open after context cancel")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not close the NAT probe connection")
	}
}

func TestRequestRelayContextCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan struct{})
	serverDone := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := readRendezvousMessage(conn); err != nil {
			serverDone <- err
			return
		}
		close(accepted)
		var b [1]byte
		_, err = conn.Read(b[:])
		serverDone <- err
	}()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, _, _, err := requestRelayViaRendezvousContext(ctx, ln.Addr().String(), "peer", "", "", "", false, 5*time.Second)
		done <- err
	}()
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("relay rendezvous request did not arrive")
	}
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("requestRelay error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("requestRelay did not unblock on context cancel")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("requestRelay unblocked after %v", elapsed)
	}
	select {
	case err := <-serverDone:
		if err == nil {
			t.Fatal("requestRelay connection stayed open after context cancel")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not close the requestRelay connection")
	}
}

func TestConnContextCancelUnblocksIO(t *testing.T) {
	for _, op := range []string{"login", "recv", "send", "raw"} {
		t.Run(op, func(t *testing.T) {
			client, server := net.Pipe()
			defer server.Close()
			ctx, cancel := context.WithCancel(context.Background())
			c := &Conn{
				sc:     NewSecureConn(client),
				peerID: "peer",
				opts:   DialOpts{Context: ctx, Timeout: 5 * time.Second},
			}
			defer c.Close()

			done := make(chan error, 1)
			switch op {
			case "login":
				go func() {
					_, err := c.Login(LoginTunnel, LoginSpec{})
					done <- err
				}()
			case "recv":
				go func() {
					_, err := c.Recv()
					done <- err
				}()
			case "send":
				go func() {
					done <- c.Send(&pb.Message{Union: &pb.Message_TestDelay{TestDelay: &pb.TestDelay{Time: 1}}})
				}()
			case "raw":
				go func() {
					_, err := c.WriteRaw([]byte("blocked"))
					done <- err
				}()
			}

			time.Sleep(50 * time.Millisecond)
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("%s error = %v, want context.Canceled", op, err)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("%s did not unblock on context cancel", op)
			}
		})
	}
}
