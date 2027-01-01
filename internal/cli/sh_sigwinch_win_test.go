//go:build windows

package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"reflect"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestTerminalSizeWatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		type size struct{ cols, rows int }
		var mu sync.Mutex
		var current size
		var failure error
		var reported []size
		blocked := make(chan struct{})
		close(blocked)
		done := make(chan struct{})
		watchTerminalSize(done, 80, 24, func() (int, int, error) {
			mu.Lock()
			defer mu.Unlock()
			return current.cols, current.rows, failure
		}, func(cols, rows int) {
			mu.Lock()
			reported = append(reported, size{cols, rows})
			wait := blocked
			mu.Unlock()
			<-wait
		})
		step := func(name string, next size, err error, want ...size) {
			t.Helper()
			mu.Lock()
			current, failure = next, err
			mu.Unlock()
			time.Sleep(4 * terminalSizePoll)
			synctest.Wait()
			mu.Lock()
			defer mu.Unlock()
			if !reflect.DeepEqual(reported, want) {
				t.Fatalf("%s: reported %v, want %v", name, reported, want)
			}
			reported = nil
		}
		step("initial size", size{80, 24}, nil)
		step("wider", size{100, 24}, nil, size{100, 24})
		step("taller", size{100, 40}, nil, size{100, 40})
		step("no console", size{50, 10}, errors.New("no console"))
		step("no area", size{0, 10}, nil)
		step("smaller", size{1, 1}, nil, size{1, 1})

		stalled := make(chan struct{})
		mu.Lock()
		blocked = stalled
		mu.Unlock()
		step("peer stops reading", size{90, 20}, nil, size{90, 20})
		step("changes while blocked", size{91, 21}, nil)
		step("more changes while blocked", size{92, 22}, nil)
		close(stalled)
		step("only the newest size follows", size{92, 22}, nil, size{92, 22})

		close(done)
		step("after the session", size{120, 50}, nil)
	})
}

func TestConsoleResizeReachesPeer(t *testing.T) {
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
	setWindow := windows.NewLazySystemDLL("kernel32.dll").NewProc("SetConsoleWindowInfo")
	resize := func(cols, rows int16) {
		window := windows.SmallRect{Right: cols - 1, Bottom: rows - 1}
		if ok, _, err := setWindow.Call(console.Fd(), 1, uintptr(unsafe.Pointer(&window))); ok == 0 {
			t.Errorf("resize console: %v", err)
		}
	}
	resize(shPipelineCols+10, shPipelineRows+2)
	input, keyboard, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	defer keyboard.Close()
	oldInput, oldOutput := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = input, console
	defer func() { os.Stdin, os.Stdout = oldInput, oldOutput }()
	if _, err := io.WriteString(keyboard, shPipelineInput); err != nil {
		t.Fatal(err)
	}
	opts, done := shPipelineMock(t, "resize", func() { resize(shPipelineCols, shPipelineRows) })
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := runShInteractiveContext(ctx, opts, nil, false); err != nil {
		t.Error(err)
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}
