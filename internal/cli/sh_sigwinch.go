//go:build !windows

package cli

import (
	"os"
	"os/signal"
	"syscall"
)

// watchTerminalSize reports the size of the local terminal after each change
// until done is closed.
func watchTerminalSize(done <-chan struct{}, _, _ int, size func() (cols, rows int, err error), report func(cols, rows int)) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGWINCH)
	go func() {
		defer signal.Stop(sigCh)
		for {
			select {
			case <-done:
				return
			case <-sigCh:
				if c, r, err := size(); err == nil && c > 0 && r > 0 {
					report(c, r)
				}
			}
		}
	}()
}
