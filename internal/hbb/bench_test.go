package hbb

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func TestBenchSamples(t *testing.T) {
	t.Setenv("RDC_DEBUG", "")
	for _, tc := range []struct {
		name          string
		direct        bool
		secured       bool
		wantTransport string
	}{
		{name: "direct-secured", direct: true, secured: true, wantTransport: "direct"},
		{name: "relay-plaintext", direct: false, secured: false, wantTransport: "relay"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer server.Close()
			_ = server.SetDeadline(time.Now().Add(2 * time.Second))
			cs, ss := NewSecureConn(client), NewSecureConn(server)
			if tc.secured {
				key := [32]byte{4, 5, 6}
				cs.SetKey(key)
				ss.SetKey(key)
			}
			const sampleCount = 4
			opts := DialOpts{Password: "test-password", OTP: "654321", Timeout: time.Second}
			peerDone := make(chan error, 1)
			stamps := make(chan int64, sampleCount)
			go func() {
				defer server.Close()
				if err := writeProtoMessage(ss, &pb.Message{Union: &pb.Message_Hash{Hash: &pb.Hash{Salt: "salt", Challenge: "challenge"}}}); err != nil {
					peerDone <- err
					return
				}
				msg, err := readProtoMessage(ss)
				if err != nil {
					peerDone <- err
					return
				}
				lr := msg.GetLoginRequest()
				if lr == nil || lr.GetUnion() != nil || !bytes.Equal(lr.GetPassword(), hashPassword("test-password", "salt", "challenge")) {
					peerDone <- errors.New("benchmark did not send the default authenticated login")
					return
				}
				o := lr.GetOption()
				if o.GetDisableKeyboard() != pb.OptionMessage_Yes || o.GetDisableClipboard() != pb.OptionMessage_Yes || o.GetDisableAudio() != pb.OptionMessage_Yes || o.GetEnableFileTransfer() != pb.OptionMessage_No {
					peerDone <- errors.New("benchmark login enabled unrelated session features")
					return
				}
				if err := writeProtoMessage(ss, &pb.Message{Union: &pb.Message_LoginResponse{LoginResponse: &pb.LoginResponse{
					Union: &pb.LoginResponse_PeerInfo{PeerInfo: &pb.PeerInfo{Version: "1.4.1"}},
				}}}); err != nil {
					peerDone <- err
					return
				}
				for i := 0; i < sampleCount; i++ {
					req, err := readProtoMessage(ss)
					if err != nil {
						peerDone <- err
						return
					}
					td := req.GetTestDelay()
					if td == nil || !td.GetFromClient() || td.GetTime() == 0 {
						peerDone <- errors.New("expected a client TestDelay round trip")
						return
					}
					stamps <- td.GetTime()
					if i == 0 {
						if err := writeProtoMessage(ss, &pb.Message{Union: &pb.Message_TestDelay{TestDelay: &pb.TestDelay{Time: 999}}}); err != nil {
							peerDone <- err
							return
						}
						echo, err := readProtoMessage(ss)
						if err != nil {
							peerDone <- err
							return
						}
						if echo.GetTestDelay() == nil || echo.GetTestDelay().GetTime() != 999 || echo.GetTestDelay().GetFromClient() {
							peerDone <- errors.New("peer TestDelay keepalive was not echoed")
							return
						}
					}
					if err := writeProtoMessage(ss, req); err != nil {
						peerDone <- err
						return
					}
				}
				if _, err := readProtoMessage(ss); err == nil {
					peerDone <- errors.New("benchmark left the connection open")
					return
				}
				peerDone <- nil
			}()
			c := &Conn{sc: cs, peerID: "123456789", direct: tc.direct, opts: opts}
			result, err := benchWithConnector(opts, sampleCount, func(DialOpts) (*Conn, error) { return c, nil })
			if err != nil {
				t.Fatal(err)
			}
			if err := <-peerDone; err != nil {
				t.Fatal(err)
			}
			close(stamps)
			seen := map[int64]bool{}
			for stamp := range stamps {
				if seen[stamp] {
					t.Fatalf("duplicate TestDelay timestamp %d", stamp)
				}
				seen[stamp] = true
			}
			if len(seen) != sampleCount {
				t.Fatalf("samples = %d, want %d", len(seen), sampleCount)
			}
			if result.Version != 1 || result.Transport != tc.wantTransport || result.Secured != tc.secured || result.Samples != sampleCount {
				t.Fatalf("unexpected result: %+v", result)
			}
			if len(result.RTTSamplesMS) != sampleCount {
				t.Fatalf("sample list = %v", result.RTTSamplesMS)
			}
			if result.RTTMinMS > result.RTTP50MS || result.RTTP50MS > result.RTTP95MS || result.RTTP95MS > result.RTTMaxMS {
				t.Fatalf("unordered latency summary: %+v", result)
			}
			if result.ConnectMS < 0 {
				t.Fatalf("negative connect time: %+v", result)
			}
			if c.opts.OTP != "" {
				t.Fatal("benchmark retained the OTP")
			}
		})
	}
}

func TestBenchStalledLoginBounded(t *testing.T) {
	t.Setenv("RDC_DEBUG", "")
	client, server := net.Pipe()
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(2 * time.Second))
	opts := DialOpts{Timeout: 40 * time.Millisecond}
	c := &Conn{sc: NewSecureConn(client), peerID: "123456789", opts: opts}
	start := time.Now()
	_, err := benchWithConnector(opts, 2, func(DialOpts) (*Conn, error) { return c, nil })
	elapsed := time.Since(start)
	if err == nil || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "login") {
		t.Fatalf("err = %v, want bounded login deadline", err)
	}
	if elapsed > time.Second {
		t.Fatalf("stalled login took %v", elapsed)
	}
	closed := make(chan error, 1)
	go func() {
		_, err := server.Read(make([]byte, 1))
		closed <- err
	}()
	select {
	case err := <-closed:
		if err == nil {
			t.Fatal("stalled login left the connection open")
		}
	case <-time.After(time.Second):
		t.Fatal("stalled login left the connection open")
	}
}

func TestBenchStalledSampleBounded(t *testing.T) {
	t.Setenv("RDC_DEBUG", "")
	client, server := net.Pipe()
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(2 * time.Second))
	ss := NewSecureConn(server)
	opts := DialOpts{Password: "test-password", Timeout: 40 * time.Millisecond}
	peerDone := make(chan error, 1)
	go func() {
		defer server.Close()
		if err := writeProtoMessage(ss, &pb.Message{Union: &pb.Message_Hash{Hash: &pb.Hash{Salt: "salt", Challenge: "challenge"}}}); err != nil {
			peerDone <- err
			return
		}
		if _, err := readProtoMessage(ss); err != nil {
			peerDone <- err
			return
		}
		if err := writeProtoMessage(ss, &pb.Message{Union: &pb.Message_LoginResponse{LoginResponse: &pb.LoginResponse{
			Union: &pb.LoginResponse_PeerInfo{PeerInfo: &pb.PeerInfo{Version: "1.4.1"}},
		}}}); err != nil {
			peerDone <- err
			return
		}
		msg, err := readProtoMessage(ss)
		if err != nil {
			peerDone <- err
			return
		}
		if msg.GetTestDelay() == nil || !msg.GetTestDelay().GetFromClient() {
			peerDone <- errors.New("missing TestDelay request")
			return
		}
		if _, err := readProtoMessage(ss); err == nil {
			peerDone <- errors.New("benchmark left the connection open after timeout")
			return
		}
		peerDone <- nil
	}()
	c := &Conn{sc: NewSecureConn(client), peerID: "123456789", opts: opts}
	start := time.Now()
	_, err := benchWithConnector(opts, 3, func(DialOpts) (*Conn, error) { return c, nil })
	elapsed := time.Since(start)
	if err == nil || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "sample 1") {
		t.Fatalf("err = %v, want bounded sample deadline", err)
	}
	if elapsed > time.Second {
		t.Fatalf("stalled sample took %v", elapsed)
	}
	select {
	case err := <-peerDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("peer did not observe connection close")
	}
}

func TestBenchRejectsInvalidSamples(t *testing.T) {
	t.Setenv("RDC_DEBUG", "")
	for _, samples := range []int{-1, 0, MaxBenchSamples + 1} {
		called := false
		_, err := benchWithConnector(DialOpts{}, samples, func(DialOpts) (*Conn, error) {
			called = true
			return nil, errors.New("must not connect")
		})
		if err == nil || !strings.Contains(err.Error(), "between 1 and 50") {
			t.Fatalf("samples=%d: err = %v", samples, err)
		}
		if called {
			t.Fatalf("samples=%d: connected before validating", samples)
		}
	}
}

func TestBenchRejectsDebugBeforeConnecting(t *testing.T) {
	t.Setenv("RDC_DEBUG", "1")
	called := false
	_, err := benchWithConnector(DialOpts{}, 1, func(DialOpts) (*Conn, error) {
		called = true
		return nil, errors.New("must not connect")
	})
	if err == nil || !strings.Contains(err.Error(), "RDC_DEBUG") || called {
		t.Fatalf("err = %v, called = %v", err, called)
	}
}

func TestBenchRedactsSecrets(t *testing.T) {
	t.Setenv("RDC_DEBUG", "")
	opts := secretBoundaryOpts()
	_, err := benchWithConnector(opts, 1, func(DialOpts) (*Conn, error) {
		return nil, errors.New("connect failed " + secretBoundaryReflection())
	})
	if err == nil {
		t.Fatal("connect failure was accepted")
	}
	secretBoundaryAssertText(t, err.Error())

	for _, boundary := range []string{"login", "close reason"} {
		t.Run(boundary, func(t *testing.T) {
			client, server := net.Pipe()
			defer server.Close()
			_ = server.SetDeadline(time.Now().Add(2 * time.Second))
			ss := NewSecureConn(server)
			peerDone := make(chan error, 1)
			go func() {
				defer server.Close()
				if err := writeProtoMessage(ss, &pb.Message{Union: &pb.Message_Hash{Hash: &pb.Hash{Salt: "salt", Challenge: "challenge"}}}); err != nil {
					peerDone <- err
					return
				}
				if _, err := readProtoMessage(ss); err != nil {
					peerDone <- err
					return
				}
				if boundary == "login" {
					if err := writeProtoMessage(ss, &pb.Message{Union: &pb.Message_LoginResponse{LoginResponse: &pb.LoginResponse{
						Union: &pb.LoginResponse_Error{Error: secretBoundaryReflection()},
					}}}); err != nil {
						peerDone <- err
						return
					}
					_, _ = readProtoMessage(ss)
					peerDone <- nil
					return
				}
				if err := writeProtoMessage(ss, &pb.Message{Union: &pb.Message_LoginResponse{LoginResponse: &pb.LoginResponse{
					Union: &pb.LoginResponse_PeerInfo{PeerInfo: &pb.PeerInfo{Version: "1.4.1"}},
				}}}); err != nil {
					peerDone <- err
					return
				}
				msg, err := readProtoMessage(ss)
				if err != nil {
					peerDone <- err
					return
				}
				if msg.GetTestDelay() == nil {
					peerDone <- errors.New("missing TestDelay request")
					return
				}
				if err := writeProtoMessage(ss, &pb.Message{Union: &pb.Message_Misc{Misc: &pb.Misc{
					Union: &pb.Misc_CloseReason{CloseReason: secretBoundaryReflection()},
				}}}); err != nil {
					peerDone <- err
					return
				}
				_, _ = readProtoMessage(ss)
				peerDone <- nil
			}()
			c := &Conn{sc: NewSecureConn(client), peerID: "synthetic-peer", opts: opts}
			_, err := benchWithConnector(opts, 1, func(DialOpts) (*Conn, error) { return c, nil })
			if err == nil {
				t.Fatal("peer failure was accepted")
			}
			secretBoundaryAssertText(t, err.Error())
			select {
			case err := <-peerDone:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("peer did not finish")
			}
			if c.opts.OTP != "" {
				t.Fatal("failed benchmark retained the OTP")
			}
		})
	}
}

func TestBenchNetworkPeer(t *testing.T) {
	t.Setenv("RDC_DEBUG", "")
	const sampleCount = 3
	opts, done := setupFileTestEnv(t, "1.4.1", func(sc *SecureConn) {
		for i := 0; i < sampleCount; i++ {
			msg, err := readProtoMessage(sc)
			if err != nil {
				return
			}
			if msg.GetTestDelay() == nil || !msg.GetTestDelay().GetFromClient() {
				return
			}
			if err := writeProtoMessage(sc, msg); err != nil {
				return
			}
		}
		_, _ = readProtoMessage(sc)
	})
	result, err := Bench(opts, sampleCount)
	if err != nil {
		t.Fatal(err)
	}
	if result.Version != 1 || result.Transport != "direct" || !result.Secured || result.Samples != sampleCount {
		t.Fatalf("unexpected network result: %+v", result)
	}
	if len(result.RTTSamplesMS) != sampleCount {
		t.Fatalf("sample list = %v", result.RTTSamplesMS)
	}
	if result.RTTMinMS > result.RTTP50MS || result.RTTP50MS > result.RTTP95MS || result.RTTP95MS > result.RTTMaxMS {
		t.Fatalf("unordered latency summary: %+v", result)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("mock peer did not finish")
	}
}
