package cli

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestDisconnectKeyEncodings(t *testing.T) {
	key, err := parseDisconnectKey(defaultDisconnectKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		input string
		want  bool
	}{
		"control byte":            {"\x11", true},
		"after other input":       {"ls\x11", true},
		"win32 key down":          {"\x1b[17;29;0;1;8;1_\x1b[81;16;17;1;8;1_", true},
		"win32 other layout":      {"\x1b[65;30;17;1;8;1_", true},
		"win32 key up":            {"\x1b[81;16;17;0;8;1_", false},
		"win32 plain q":           {"\x1b[81;16;113;1;0;1_", false},
		"win32 AltGr+Q":           {"\x1b[81;16;92;1;9;1_", false},
		"win32 Ctrl alone":        {"\x1b[17;29;0;1;8;1_", false},
		"CSI u":                   {"\x1b[113;5u", true},
		"CSI u with Num Lock":     {"\x1b[113;133u", true},
		"CSI u press":             {"\x1b[113;5:1u", true},
		"CSI u release":           {"\x1b[113;5:3u", false},
		"CSI u base layout":       {"\x1b[113::97;5u", true},
		"CSI u Ctrl+Shift":        {"\x1b[113;6u", false},
		"CSI u Ctrl+W":            {"\x1b[119;5u", false},
		"modifyOtherKeys":         {"\x1b[27;5;113~", true},
		"modifyOtherKeys, Ctrl+C": {"\x1b[27;5;99~", false},
		"interrupt":               {"\x03", false},
		"EOF, suspend, flow stop": {"\x04\x1a\x13", false},
		"letters":                 {"qQ", false},
		"arrow and Alt+Q":         {"\x1b[A\x1bq", false},
	} {
		if got := key.MatchString(tc.input); got != tc.want {
			t.Errorf("%s: match %q = %v, want %v", name, tc.input, got, tc.want)
		}
	}
}

func TestDisconnectKeyValidation(t *testing.T) {
	if key, err := parseDisconnectKey("none"); key != nil || err != nil {
		t.Fatalf("none = %v, %v", key, err)
	}
	if key, err := parseDisconnectKey("Ctrl-X"); err != nil || !key.MatchString("\x18") || key.MatchString("\x11") {
		t.Fatalf("Ctrl-X = %v, %v", key, err)
	}
	for _, name := range []string{"", "q", "ctrl-", "ctrl-1", "ctrl-qq", "ctrl+q", "alt-q", "ctrl-c", "ctrl-h", "ctrl-i", "ctrl-j", "ctrl-m"} {
		var usage *UsageError
		if _, err := parseDisconnectKey(name); !errors.As(err, &usage) {
			t.Errorf("%q: err = %v, want a usage error", name, err)
		}
	}
	setupExecTestEnv(t)
	for _, args := range [][]string{
		{"sh", "123456789", "--disconnect-key", "ctrl-c"},
		{"sh", "123456789", "--disconnect-key", "ctrl-x", "true"},
	} {
		if _, err := runCLI(t, args...); err == nil || !strings.Contains(err.Error(), "--disconnect-key") {
			t.Errorf("%v: err = %v", args, err)
		}
	}
}

type stalledPeer struct{ started, release chan struct{} }

func (p stalledPeer) Write([]byte) (int, error) {
	close(p.started)
	<-p.release
	return 0, io.ErrClosedPipe
}

func TestDisconnectKeySeenWhilePeerIsStalled(t *testing.T) {
	key, err := parseDisconnectKey(defaultDisconnectKey)
	if err != nil {
		t.Fatal(err)
	}
	queue := newShInputQueue(key, nil)
	peer := stalledPeer{make(chan struct{}), make(chan struct{})}
	forwarded := make(chan error, 1)
	go func() { forwarded <- queue.forward(context.Background(), peer) }()
	if _, err := queue.Write([]byte("first")); err != nil {
		t.Fatal(err)
	}
	<-peer.started
	pressed := make(chan error, 1)
	go func() {
		if _, err := queue.Write([]byte(strings.Repeat("x", 1<<20))); err != nil {
			pressed <- err
			return
		}
		_, err := queue.Write([]byte{0x11})
		pressed <- err
	}()
	select {
	case err := <-pressed:
		if err != errShDisconnect {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a stalled peer blocked the disconnect key")
	}
	close(peer.release)
	if err := <-forwarded; err != io.ErrClosedPipe {
		t.Fatalf("forward = %v", err)
	}
}

func TestShInputQueueKeepsOrderAndStops(t *testing.T) {
	key, err := parseDisconnectKey(defaultDisconnectKey)
	if err != nil {
		t.Fatal(err)
	}
	queue := newShInputQueue(key, nil)
	reader, writer := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- queue.forward(ctx, writer) }()
	want := strings.Repeat("0123456789", 500)
	for i := 0; i < len(want); i += 7 {
		if _, err := queue.Write([]byte(want[i:min(i+7, len(want))])); err != nil {
			t.Fatal(err)
		}
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(reader, got); err != nil || string(got) != want {
		t.Fatalf("forwarded input differs: %v", err)
	}
	cancel()
	select {
	case err := <-stopped:
		if err != context.Canceled {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("forwarding outlived the session")
	}
}

func TestLocalTerminalResetLeavesOnlyAnActiveAlternateScreen(t *testing.T) {
	const leave = "\x1b[?1049l"
	for name, tc := range map[string]struct {
		output []string
		want   bool
	}{
		"never entered":    {[]string{"text\x1b[?25l"}, false},
		"entered":          {[]string{"\x1b[?1049h", "text"}, true},
		"entered and left": {[]string{"\x1b[?1049h text \x1b[?1049l"}, false},
		"split sequence":   {[]string{"text\x1b[?10", "49h"}, true},
		"left, then split": {[]string{"\x1b[?1049h", "\x1b[?1049", "l"}, false},
		"combined modes":   {[]string{"\x1b[?1049;25h"}, true},
		"old variant":      {[]string{"\x1b[?47h"}, true},
	} {
		var screen altScreenTracker
		for _, chunk := range tc.output {
			screen.observe([]byte(chunk))
		}
		reset := screen.reset()
		if got := strings.HasPrefix(reset, leave); got != tc.want {
			t.Errorf("%s: leaves alternate screen = %v, want %v", name, got, tc.want)
		}
		if !strings.Contains(reset, "\x1b[?25h") {
			t.Errorf("%s: cursor stays hidden", name)
		}
	}
}
