package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
)

const (
	defaultDisconnectKey = "ctrl-q"
	noDisconnectKey      = "none"
)

var errShDisconnect = errors.New("disconnected by user")

// parseDisconnectKey returns a pattern matching the key as a terminal sends it.
// Programs on the peer can switch the local terminal to other encodings: a
// Windows 11 console host enables win32-input-mode (CSI ? 9001 h) in every
// terminal it serves, and others use CSI u or xterm's modifyOtherKeys. The
// modifier values are Ctrl alone or with Caps Lock and Num Lock.
func parseDisconnectKey(name string) (*regexp.Regexp, error) {
	name = strings.ToLower(name)
	if name == noDisconnectKey {
		return nil, nil
	}
	letter, ok := strings.CutPrefix(name, "ctrl-")
	if !ok || len(letter) != 1 || letter[0] < 'a' || letter[0] > 'z' {
		return nil, usageErrorf("--disconnect-key must be ctrl-<letter> or %s", noDisconnectKey)
	}
	if strings.Contains("chijm", letter) {
		return nil, usageErrorf("--disconnect-key cannot be %s: the remote shell needs it as interrupt, Backspace, Tab or Enter", name)
	}
	code := letter[0] & 0x1f
	return regexp.Compile(fmt.Sprintf(
		`\x%02x|\x1b\[(?:\d*;\d*;%d;1;\d*;\d*_|%d[:\d]*;(?:5|69|133|197)(?::[12])?(?:;[:\d]*)?u|27;5;%d~)`,
		code, code, letter[0], letter[0]))
}

// shInputQueue separates reading the keyboard from sending to the peer, so a
// peer that stops reading cannot keep the disconnect key from being seen.
type shInputQueue struct {
	key     *regexp.Regexp
	exit    *shExitDetect
	ready   chan struct{}
	mu      sync.Mutex
	pending []byte
}

func newShInputQueue(key *regexp.Regexp, exit *shExitDetect) *shInputQueue {
	return &shInputQueue{key: key, exit: exit, ready: make(chan struct{}, 1)}
}

func (q *shInputQueue) Write(p []byte) (int, error) {
	if q.key != nil && q.key.Match(p) {
		return 0, errShDisconnect
	}
	if q.exit != nil {
		q.exit.input(p)
	}
	q.mu.Lock()
	q.pending = append(q.pending, p...)
	q.mu.Unlock()
	select {
	case q.ready <- struct{}{}:
	default:
	}
	return len(p), nil
}

func (q *shInputQueue) forward(ctx context.Context, output io.Writer) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-q.ready:
		}
		q.mu.Lock()
		data := q.pending
		q.pending = nil
		q.mu.Unlock()
		for len(data) > 0 {
			n, err := output.Write(data[:min(len(data), 1024)])
			if err != nil {
				return err
			}
			data = data[n:]
		}
	}
}

// localTerminalReset turns off modes a remote program may have left on when the
// session ends under it: mouse and focus reports, bracketed paste,
// win32-input-mode, application keys, a hidden cursor and text attributes.
const localTerminalReset = "\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?1004l\x1b[?2004l\x1b[?9001l\x1b[?1l\x1b>\x1b[?25h\x1b[0m"

var altScreenSwitch = regexp.MustCompile(`\x1b\[\?(?:\d+;)*(?:1049|1047|47)(?:;\d+)*([hl])`)

// altScreenTracker remembers whether output left the alternate screen active.
// Leaving it unconditionally would move the cursor of a terminal not using it.
type altScreenTracker struct {
	active bool
	tail   []byte
}

func (a *altScreenTracker) observe(p []byte) {
	data := append(a.tail, p...)
	if all := altScreenSwitch.FindAllSubmatch(data, -1); len(all) > 0 {
		a.active = all[len(all)-1][1][0] == 'h'
	}
	a.tail = append([]byte(nil), data[max(0, len(data)-16):]...)
}

func (a *altScreenTracker) reset() string {
	if a.active {
		return "\x1b[?1049l" + localTerminalReset
	}
	return localTerminalReset
}
