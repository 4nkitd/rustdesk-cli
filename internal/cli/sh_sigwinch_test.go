//go:build !windows

package cli

import (
	"os"
	"syscall"
	"testing"
	"time"
)

func TestSigwinchReportsTerminalSize(t *testing.T) {
	type size struct{ cols, rows int }
	reported := make(chan size, 1)
	done := make(chan struct{})
	defer close(done)
	watchTerminalSize(done, 80, 24, func() (int, int, error) { return 100, 40, nil }, func(cols, rows int) { reported <- size{cols, rows} })
	if err := syscall.Kill(os.Getpid(), syscall.SIGWINCH); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-reported:
		if got != (size{100, 40}) {
			t.Fatalf("reported %v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("size not reported")
	}
}
