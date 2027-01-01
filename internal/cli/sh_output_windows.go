package cli

import (
	"os"

	"golang.org/x/sys/windows"
)

// prepareShOutput makes the console show remote output like a terminal and
// returns a function that restores it. A remote console or full-screen program
// moves straight down with a bare LF; without DISABLE_NEWLINE_AUTO_RETURN the
// local console also returns to the first column.
func prepareShOutput(output *os.File) (restore func()) {
	console := windows.Handle(output.Fd())
	var before uint32
	if err := windows.GetConsoleMode(console, &before); err != nil {
		return func() {}
	}
	mode := before | windows.ENABLE_PROCESSED_OUTPUT | windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING
	if windows.SetConsoleMode(console, mode|windows.DISABLE_NEWLINE_AUTO_RETURN) != nil {
		// Some older consoles support escape sequences but not this flag.
		_ = windows.SetConsoleMode(console, mode)
	}
	return func() { _ = windows.SetConsoleMode(console, before) }
}
