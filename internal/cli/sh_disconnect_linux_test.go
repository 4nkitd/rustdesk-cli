package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func openTestTerminal(t *testing.T) (keyboard, terminal *os.File) {
	t.Helper()
	keyboard, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudoterminal: %v", err)
	}
	t.Cleanup(func() { keyboard.Close() })
	if err := unix.IoctlSetPointerInt(int(keyboard.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	number, err := unix.IoctlGetInt(int(keyboard.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	terminal, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { terminal.Close() })
	return keyboard, terminal
}

func TestDisconnectKeyInTerminal(t *testing.T) {
	keyboard, terminal := openTestTerminal(t)
	settings := func() *unix.Termios {
		state, err := unix.IoctlGetTermios(int(terminal.Fd()), unix.TCGETS)
		if err != nil {
			t.Error(err)
			return &unix.Termios{}
		}
		return state
	}
	before := settings()
	oldInput, oldOutput := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = terminal, terminal
	defer func() { os.Stdin, os.Stdout = oldInput, oldOutput }()
	key, err := parseDisconnectKey(defaultDisconnectKey)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	// The mock presses the key once input has arrived, then requires a close
	// request followed by the end of the connection.
	opts, done := shPipelineMock(t, "disconnect", func() { _, _ = keyboard.Write([]byte{0x11}) })
	result := make(chan error, 1)
	go func() { result <- runShInteractiveContext(ctx, opts, key, true) }()
	for settings().Lflag&unix.ICANON != 0 {
		if ctx.Err() != nil {
			t.Fatal("terminal never entered raw mode")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := io.WriteString(keyboard, shPipelineInput); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != errShDisconnect {
		t.Fatalf("err = %v, want a disconnect", err)
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if after := settings(); !reflect.DeepEqual(before, after) {
		t.Errorf("terminal settings not restored: %+v, want %+v", after, before)
	}
	output := make([]byte, 4096)
	n, err := keyboard.Read(output)
	if err != nil || !strings.HasSuffix(string(output[:n]), localTerminalReset) {
		t.Errorf("terminal output %q, err %v; want it to end with the reset", output[:n], err)
	}
}
