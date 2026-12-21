package cli

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type tunnelSyncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (b *tunnelSyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *tunnelSyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func tunnelTestListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

func waitTunnelString(t *testing.T, buf *tunnelSyncBuffer, want string) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		if strings.Contains(buf.String(), want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("log %q does not contain %q", buf.String(), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestServeTunnelListenersMaxConnections(t *testing.T) {
	ln := tunnelTestListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	started := make(chan struct{}, 4)
	var logs tunnelSyncBuffer
	handler := func(ctx context.Context, conn net.Conn) error {
		started <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	}

	result := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		result <- serveTunnelListeners(ctx, []tunnelListener{{listener: ln, handle: handler}}, 1, &logs)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-finished:
		case <-time.After(2 * time.Second):
			t.Error("listener service did not stop")
		}
	})

	first, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first connection did not reach handler")
	}

	second, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	second.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if n, err := second.Read(b[:]); err == nil || n != 0 {
		t.Fatalf("excess connection remained open: n=%d err=%v", n, err)
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("timed out waiting for excess connection to be closed")
	}
	select {
	case <-started:
		t.Fatal("excess connection reached handler")
	default:
	}
	waitTunnelString(t, &logs, "max connections (1) reached")

	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("serve returned %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("listener service did not stop on cancellation")
	}
}

func TestServeTunnelListenersLogsConnectionErrors(t *testing.T) {
	ln := tunnelTestListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	called := make(chan struct{}, 1)
	var logs tunnelSyncBuffer
	handler := func(ctx context.Context, conn net.Conn) error {
		called <- struct{}{}
		return errors.New("dial peer: boom")
	}

	result := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		result <- serveTunnelListeners(ctx, []tunnelListener{{listener: ln, handle: handler}}, 8, &logs)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-finished:
		case <-time.After(2 * time.Second):
			t.Error("listener service did not stop")
		}
	})

	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case <-called:
	case <-time.After(time.Second):
		t.Fatal("connection did not reach handler")
	}
	waitTunnelString(t, &logs, "tunnel: dial peer: boom")

	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("serve returned %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("listener service did not stop on cancellation")
	}
}

func TestServeTunnelListenersMultipleListeners(t *testing.T) {
	first := tunnelTestListener(t)
	second := tunnelTestListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	handled := make(chan int, 2)
	service := func(id int, ln net.Listener) tunnelListener {
		return tunnelListener{
			listener: ln,
			handle: func(ctx context.Context, conn net.Conn) error {
				handled <- id
				return nil
			},
		}
	}
	result := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		result <- serveTunnelListeners(ctx, []tunnelListener{service(1, first), service(2, second)}, 2, nil)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-finished:
		case <-time.After(2 * time.Second):
			t.Error("listener service did not stop")
		}
	})

	for _, ln := range []net.Listener{first, second} {
		conn, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
	}
	got := map[int]bool{}
	for len(got) < 2 {
		select {
		case id := <-handled:
			got[id] = true
		case <-time.After(time.Second):
			t.Fatalf("handled listeners = %v, want 1 and 2", got)
		}
	}
	if !got[1] || !got[2] {
		t.Fatalf("handled listeners = %v, want 1 and 2", got)
	}

	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("serve returned %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("listener service did not stop on cancellation")
	}
}
