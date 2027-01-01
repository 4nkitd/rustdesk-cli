package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseExitDetect(t *testing.T) {
	for name, want := range map[string]bool{"auto": true, "Off": false, "AUTO": true} {
		got, err := parseExitDetect(name)
		if err != nil || got != want {
			t.Errorf("parseExitDetect(%q) = %v, %v; want %v", name, got, err, want)
		}
	}
	for _, name := range []string{"", "on", "always", "yes"} {
		var usage *UsageError
		if _, err := parseExitDetect(name); !errors.As(err, &usage) {
			t.Errorf("parseExitDetect(%q) err = %v, want usage error", name, err)
		}
	}
}

func TestWindowsExitHangDetection(t *testing.T) {
	for _, tc := range []struct {
		platform, version string
		want              bool
	}{
		{"Windows", "1.5.5", true},
		{"windows", "1.5.4", true},
		{"Windows", "1.5", true},
		{"Windows", "v1.5.5-rc1", true},
		{"Windows", "1.6.0", false},
		{"Windows", "1.5.6", false},
		{"Windows", "2.0.0", false},
		{"Linux", "1.5.5", false},
		{"macOS", "1.5.5", false},
		{"Windows", "", false},
		{"Windows", "dev", false},
	} {
		if got := windowsExitHang(tc.platform, tc.version); got != tc.want {
			t.Errorf("windowsExitHang(%q, %q) = %v, want %v", tc.platform, tc.version, got, tc.want)
		}
	}
}

func TestInteractiveExitDetectGating(t *testing.T) {
	for _, tc := range []struct {
		name          string
		raw, enabled  bool
		platform, ver string
		want          bool
	}{
		{"affected", true, true, "Windows", "1.5.5", true},
		{"piped stdin", false, true, "Windows", "1.5.5", false},
		{"disabled", true, false, "Windows", "1.5.5", false},
		{"fixed peer", true, true, "Windows", "1.5.6", false},
		{"linux peer", true, true, "Linux", "1.5.5", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			triggered := make(chan struct{}, 1)
			detector := newInteractiveExitDetect(tc.raw, tc.enabled, tc.platform, tc.ver, func() { triggered <- struct{}{} })
			if (detector != nil) != tc.want {
				t.Fatalf("detector = %v, want present=%v", detector, tc.want)
			}
			if detector == nil {
				return
			}
			detector.grace = 40 * time.Millisecond
			detector.input([]byte("exit\r"))
			select {
			case <-triggered:
			case <-time.After(2 * time.Second):
				t.Fatal("detector did not trigger")
			}
		})
	}
}

func newTestExitDetect(grace time.Duration) (*shExitDetect, chan struct{}) {
	triggered := make(chan struct{}, 4)
	detector := newShExitDetect(grace, func() { triggered <- struct{}{} })
	return detector, triggered
}

func win32Keys(text string) string {
	var b strings.Builder
	for _, r := range text {
		if r == '\r' {
			b.WriteString("\x1b[13;28;13;1;0;1_")
		} else {
			fmt.Fprintf(&b, "\x1b[%d;16;%d;1;0;1_", r, r)
		}
	}
	return b.String()
}

func csiUKeys(text string) string {
	var b strings.Builder
	for _, r := range text {
		fmt.Fprintf(&b, "\x1b[%d;1u", r)
	}
	return b.String()
}

func modifyOtherKeysInput(text string) string {
	var b strings.Builder
	for _, r := range text {
		fmt.Fprintf(&b, "\x1b[27;1;%d~", r)
	}
	return b.String()
}

func TestExitDetectArmsOnExitCommand(t *testing.T) {
	for _, input := range []string{"exit\r", "exit\n", "exit 7\r", "exit -1\r", "exit\r\r", "exit\r\n", "logout\r", "  Exit  \r", "exX\x7fit\r"} {
		t.Run(strings.TrimSpace(input), func(t *testing.T) {
			detector, triggered := newTestExitDetect(60 * time.Millisecond)
			defer detector.stop()
			detector.input([]byte(input))
			select {
			case <-triggered:
			case <-time.After(2 * time.Second):
				t.Fatal("exit command did not trigger the fallback close")
			}
		})
	}
}

func TestExitDetectIgnoresOtherLines(t *testing.T) {
	for _, input := range []string{"exiting\r", "exit now\r", "exit(\r", "exittq\r", "ls\r", "exi\x03t\r"} {
		t.Run(strings.TrimSpace(input), func(t *testing.T) {
			detector, triggered := newTestExitDetect(60 * time.Millisecond)
			defer detector.stop()
			detector.input([]byte(input))
			select {
			case <-triggered:
				t.Fatal("non-exit input triggered the fallback close")
			case <-time.After(200 * time.Millisecond):
			}
		})
	}
}

func TestExitDetectDecodesEncodedKeys(t *testing.T) {
	for name, input := range map[string]string{
		"win32 letters":        win32Keys("exit\r"),
		"win32 exit 7":         win32Keys("exit 7\r"),
		"win32 key up ignored": "\x1b[101;16;101;0;0;1_" + win32Keys("exit\r"),
		"csi u letters":        csiUKeys("exit\r"),
		"csi u release":        "\x1b[101;1:3u" + csiUKeys("exit\r"),
		"csi u shifted":        "\x1b[69;2u\x1b[88;2u\x1b[73;2u\x1b[84;2u\x1b[13;1u",
		"modifyOtherKeys":      modifyOtherKeysInput("exit\r"),
	} {
		t.Run(name, func(t *testing.T) {
			detector, triggered := newTestExitDetect(60 * time.Millisecond)
			defer detector.stop()
			detector.input([]byte(input))
			select {
			case <-triggered:
			case <-time.After(2 * time.Second):
				t.Fatal("encoded exit command did not trigger the fallback close")
			}
		})
	}
}

func TestExitDetectDecodesSplitSequences(t *testing.T) {
	detector, triggered := newTestExitDetect(60 * time.Millisecond)
	defer detector.stop()
	encoded := win32Keys("exit\r")
	for i := 0; i < len(encoded); i++ {
		detector.input([]byte{encoded[i]})
	}
	select {
	case <-triggered:
	case <-time.After(2 * time.Second):
		t.Fatal("split encoded exit command did not trigger the fallback close")
	}
}

func TestExitDetectIgnoresEncodedControlAndOtherSequences(t *testing.T) {
	for name, input := range map[string]string{
		"win32 ctrl breaks line": "ex" + "\x1b[67;46;3;1;8;1_" + "it\r",
		"csi u ctrl breaks line": "ex" + "\x1b[99;5u" + "it\r",
		"arrow breaks line":      "ex\x1b[Ait\r",
		"csi u super":            csiUKeys("ex") + "\x1b[105;9u" + csiUKeys("t\r"),
	} {
		t.Run(name, func(t *testing.T) {
			detector, triggered := newTestExitDetect(60 * time.Millisecond)
			defer detector.stop()
			detector.input([]byte(input))
			select {
			case <-triggered:
				t.Fatal("non-exit encoded input triggered the fallback close")
			case <-time.After(200 * time.Millisecond):
			}
		})
	}
}

func TestExitDetectAcceptsCommandEcho(t *testing.T) {
	for name, chunks := range map[string][]string{
		"single chunk":   {"exit\r\n"},
		"split echo":     {"e", "xit", "\r\n"},
		"upper and ansi": {"\x1b[?25lEXIT\r\n"},
		"no echo":        {"\r\n"},
		"silent":         nil,
	} {
		t.Run(name, func(t *testing.T) {
			detector, triggered := newTestExitDetect(80 * time.Millisecond)
			defer detector.stop()
			detector.input([]byte("exit\r"))
			for _, chunk := range chunks {
				detector.observeOutput([]byte(chunk))
			}
			select {
			case <-triggered:
			case <-time.After(2 * time.Second):
				t.Fatal("allowed output prevented the fallback close")
			}
		})
	}
}

func TestExitDetectRepeatedEnterKeepsEcho(t *testing.T) {
	deterministic := newDeterministicExitDetect(time.Second)
	deterministic.detector.input([]byte("exit\r\r"))
	if len(deterministic.callbacks) != 2 {
		t.Fatalf("callbacks = %d, want 2 (arm and restarted grace)", len(deterministic.callbacks))
	}
	deterministic.detector.observeOutput([]byte("exit\r\n"))
	deterministic.fireLast()
	if !deterministic.fired() {
		t.Fatal("echo of the exit command was rejected after a repeated Enter")
	}
}

func TestExitDetectStaleTimerCannotFire(t *testing.T) {
	deterministic := newDeterministicExitDetect(time.Second)
	deterministic.detector.input([]byte("exit\r"))
	deterministic.detector.input([]byte("\r"))
	if len(deterministic.callbacks) != 2 {
		t.Fatalf("callbacks = %d, want 2", len(deterministic.callbacks))
	}
	deterministic.fire(0)
	if deterministic.fired() {
		t.Fatal("stale timer callback closed the session after the grace restarted")
	}
	deterministic.fire(1)
	if !deterministic.fired() {
		t.Fatal("current timer callback did not fire")
	}
}

type deterministicExitDetect struct {
	detector  *shExitDetect
	callbacks []func()
	triggered bool
}

func newDeterministicExitDetect(grace time.Duration) *deterministicExitDetect {
	d := &deterministicExitDetect{}
	d.detector = newShExitDetect(grace, func() { d.triggered = true })
	d.detector.schedule = func(_ time.Duration, f func()) func() bool {
		d.callbacks = append(d.callbacks, f)
		return func() bool { return true }
	}
	return d
}

func (d *deterministicExitDetect) fire(index int) { d.callbacks[index]() }

func (d *deterministicExitDetect) fireLast() { d.fire(len(d.callbacks) - 1) }

func (d *deterministicExitDetect) fired() bool { return d.triggered }

func TestExitDetectDisarmsOnPromptOrOtherOutput(t *testing.T) {
	for _, output := range []string{"PS C:\\Users\\jane> ", "no such command\r\n", "\x07", "exit2"} {
		t.Run(strings.TrimSpace(output), func(t *testing.T) {
			detector, triggered := newTestExitDetect(80 * time.Millisecond)
			defer detector.stop()
			detector.input([]byte("exit\r"))
			detector.observeOutput([]byte(output))
			select {
			case <-triggered:
				t.Fatalf("output %q did not disarm the fallback close", output)
			case <-time.After(250 * time.Millisecond):
			}
		})
	}
}

func TestExitDetectDisarmsOnFurtherTyping(t *testing.T) {
	deterministic := newDeterministicExitDetect(time.Second)
	deterministic.detector.input([]byte("exit\r"))
	deterministic.detector.input([]byte("x"))
	deterministic.fireLast()
	if deterministic.fired() {
		t.Fatal("typing after exit did not disarm the fallback close")
	}
}

func TestExitDetectFiresOnce(t *testing.T) {
	detector, triggered := newTestExitDetect(40 * time.Millisecond)
	defer detector.stop()
	detector.input([]byte("exit\r"))
	select {
	case <-triggered:
	case <-time.After(2 * time.Second):
		t.Fatal("fallback never fired")
	}
	time.Sleep(120 * time.Millisecond)
	select {
	case <-triggered:
		t.Fatal("fallback fired more than once")
	default:
	}
}

func TestInputQueueArmsExitDetectAndForwardsInput(t *testing.T) {
	detector, triggered := newTestExitDetect(40 * time.Millisecond)
	defer detector.stop()
	queue := newShInputQueue(nil, detector)
	if n, err := queue.Write([]byte("exit\r")); err != nil || n != 5 {
		t.Fatalf("Write = %d, %v; want 5, nil", n, err)
	}
	select {
	case <-triggered:
	case <-time.After(2 * time.Second):
		t.Fatal("queue input did not arm the exit fallback")
	}
	var sent captureBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go queue.forward(ctx, &sent)
	deadline := time.Now().Add(time.Second)
	for sent.String() != "exit\r" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if sent.String() != "exit\r" {
		t.Fatalf("forwarded %q, want queued input", sent.String())
	}
}

type captureBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *captureBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.Write(p)
}

func (c *captureBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func TestExitDetectFlagValidation(t *testing.T) {
	setupExecTestEnv(t)
	for _, args := range [][]string{
		{"sh", "123456789", "--exit-detect", "maybe"},
		{"sh", "123456789", "--exit-detect", "off", "true"},
	} {
		if _, err := runCLI(t, args...); err == nil || !strings.Contains(err.Error(), "--exit-detect") {
			t.Errorf("%v: err = %v", args, err)
		}
	}
}
