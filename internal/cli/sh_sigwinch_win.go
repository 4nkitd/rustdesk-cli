//go:build windows

package cli

import "time"

const terminalSizePoll = 250 * time.Millisecond

// watchTerminalSize reports the size of the local terminal after each change
// until done is closed. Windows has no SIGWINCH, and its console resize events
// share the input queue with the keyboard, where reading stdin discards them.
func watchTerminalSize(done <-chan struct{}, cols, rows int, size func() (cols, rows int, err error), report func(cols, rows int)) {
	go func() {
		ticker := time.NewTicker(terminalSizePoll)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				c, r, err := size()
				if err != nil || c <= 0 || r <= 0 || c == cols && r == rows {
					continue
				}
				cols, rows = c, r
				report(c, r)
			}
		}
	}()
}
