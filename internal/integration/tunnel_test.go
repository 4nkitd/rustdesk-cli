package integration

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"testing"
	"time"

	"github.com/4nkitd/rustdesk-cli/internal/hbb"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func tunnelFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func startTunnelCLI(t *testing.T, h cliHarness, globalArgs []string, localPort int) (*exec.Cmd, context.CancelFunc, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	args := append(append([]string(nil), globalArgs...),
		"tunnel", fixtureID, "-L", fmt.Sprintf("%d:localhost:22", localPort), "--max-connections", "4")
	cmd := h.command(ctx, t.TempDir(), args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	return cmd, cancel, &stdout, &stderr
}

func dialTunnelLocal(t *testing.T, port int, stdout, stderr *bytes.Buffer, cancel context.CancelFunc) net.Conn {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for {
		conn, err := net.DialTimeout("tcp4", addr, 150*time.Millisecond)
		if err == nil {
			if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				conn.Close()
				t.Fatal(err)
			}
			return conn
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("local tunnel listener %s did not start: %v\nstdout: %s\nstderr: %s", addr, err, stdout.String(), stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func tunnelLocalEcho(t *testing.T, conn net.Conn, payload string) {
	t.Helper()
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("write local tunnel: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read local tunnel: %v", err)
	}
	if string(buf) != payload {
		t.Fatalf("tunnel echo = %q, want %q", buf, payload)
	}
}

func TestCLITunnelMuxAndFallback(t *testing.T) {
	h := buildCLI(t)

	t.Run("mux shared across local connections", func(t *testing.T) {
		fixture := newTunnelFixture(t, &pb.Features{PortForwardMux: true}, func(sc *hbb.SecureConn, login *pb.LoginRequest) error {
			pf := login.GetPortForward()
			if pf == nil || !pf.GetMultiplex() || pf.GetHost() != "localhost" || pf.GetPort() != 22 {
				return errors.New("unexpected tunnel probe login")
			}
			for {
				var message pb.Message
				if err := readProto(sc, &message); err != nil {
					return nil
				}
				channel := message.GetPortForwardChannel()
				if channel == nil {
					continue
				}
				switch union := channel.GetUnion().(type) {
				case *pb.PortForwardChannel_Open:
					id := union.Open.GetChannelId()
					if union.Open.GetHost() != "localhost" || union.Open.GetPort() != 22 || union.Open.GetWindow() != 256<<10 {
						return errors.New("unexpected mux Open")
					}
					if err := writeProto(sc, &pb.Message{Union: &pb.Message_PortForwardChannel{PortForwardChannel: &pb.PortForwardChannel{
						Union: &pb.PortForwardChannel_Opened{Opened: &pb.PortForwardOpened{
							ChannelId: id, Success: true, Window: hbb.MuxChannelWindow,
						}},
					}}}); err != nil {
						return err
					}
				case *pb.PortForwardChannel_Data:
					if err := writeProto(sc, &pb.Message{Union: &pb.Message_PortForwardChannel{PortForwardChannel: &pb.PortForwardChannel{
						Union: &pb.PortForwardChannel_Data{Data: &pb.PortForwardData{
							ChannelId: union.Data.GetChannelId(), Data: union.Data.GetData(),
						}},
					}}}); err != nil {
						return err
					}
				}
			}
		})
		port := tunnelFreePort(t)
		cmd, cancel, stdout, stderr := startTunnelCLI(t, h, fixture.args, port)
		for _, payload := range []string{"mux-one", "mux-two"} {
			conn := dialTunnelLocal(t, port, stdout, stderr, cancel)
			tunnelLocalEcho(t, conn, payload)
			conn.Close()
		}
		cancel()
		_ = cmd.Wait()
		fixture.rendezvous.check(t)
		fixture.peer.check(t)
	})

	t.Run("legacy probe falls back on same connection", func(t *testing.T) {
		fixture := newTunnelFixture(t, nil, func(sc *hbb.SecureConn, login *pb.LoginRequest) error {
			pf := login.GetPortForward()
			if pf == nil || !pf.GetMultiplex() || pf.GetHost() != "localhost" || pf.GetPort() != 22 {
				return errors.New("legacy probe did not request multiplex")
			}
			sc.SetRaw()
			buf := make([]byte, 256)
			for {
				n, err := sc.Read(buf)
				if n > 0 {
					if _, werr := sc.Write(buf[:n]); werr != nil {
						return nil
					}
				}
				if err != nil {
					return nil
				}
			}
		})
		port := tunnelFreePort(t)
		cmd, cancel, stdout, stderr := startTunnelCLI(t, h, fixture.args, port)
		conn := dialTunnelLocal(t, port, stdout, stderr, cancel)
		tunnelLocalEcho(t, conn, "legacy-pass")
		conn.Close()
		cancel()
		_ = cmd.Wait()
		fixture.rendezvous.check(t)
		fixture.peer.check(t)
	})
}
