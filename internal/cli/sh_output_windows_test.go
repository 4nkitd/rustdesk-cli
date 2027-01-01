package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The console itself decides what a line feed does, so this checks the cursor
// of a real console during a session, not just the mode bits.
func TestInteractiveOutputInConsole(t *testing.T) {
	// The test needs a console of its own, so it runs again in a new hidden one.
	if os.Getenv("RDCLI_TEST_CONSOLE") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), "RDCLI_TEST_CONSOLE=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NEW_CONSOLE}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	console, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer console.Close()
	handle := windows.Handle(console.Fd())
	mode := func() (mode uint32) {
		if err := windows.GetConsoleMode(handle, &mode); err != nil {
			t.Error(err)
		}
		return mode
	}
	column := func(text string) int16 {
		if _, err := io.WriteString(console, text); err != nil {
			t.Error(err)
		}
		var info windows.ConsoleScreenBufferInfo
		if err := windows.GetConsoleScreenBufferInfo(handle, &info); err != nil {
			t.Error(err)
		}
		return info.CursorPosition.X
	}
	oldInput, oldOutput := os.Stdin, os.Stdout
	defer func() { os.Stdin, os.Stdout = oldInput, oldOutput }()
	const plain = windows.ENABLE_PROCESSED_OUTPUT | windows.ENABLE_WRAP_AT_EOL_OUTPUT
	for _, before := range []uint32{plain, plain | windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING, windows.ENABLE_PROCESSED_OUTPUT} {
		if err := windows.SetConsoleMode(handle, before); err != nil {
			t.Fatal(err)
		}
		input, keyboard, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdin, os.Stdout = input, console
		if _, err := io.WriteString(keyboard, shPipelineInput); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		opts, done := shPipelineMock(t, "cancel", func() {
			if got := column("\r\nabc\ndef"); got != 6 {
				t.Errorf("mode %#x: cursor in column %d after a line feed, want 6", before, got)
			}
			if got := column("\r\x1b[9C"); got != 9 {
				t.Errorf("mode %#x: escape sequence moved the cursor to column %d, want 9", before, got)
			}
			if got := mode(); got&before != before {
				t.Errorf("mode %#x: session cleared flags: %#x", before, got)
			}
			cancel()
		})
		if err := runShInteractiveContext(ctx, opts, nil, false); !errors.Is(err, context.Canceled) {
			t.Errorf("mode %#x: %v", before, err)
		}
		for range 2 {
			if err := <-done; err != nil {
				t.Errorf("mode %#x: %v", before, err)
			}
		}
		if got := mode(); got != before {
			t.Errorf("mode not restored: %#x, want %#x", got, before)
		}
		input.Close()
		keyboard.Close()
	}
}
