package cli

import (
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultExitDetect = "auto"
	noExitDetect      = "off"
)

// errShExitDetect is returned when a Windows peer that never reports the shell
// exit left the terminal silent after an exit command (rustdesk/rustdesk#17870,
// fixed upstream in rustdesk/rustdesk#17884 after 1.5.5).
var errShExitDetect = errors.New("remote shell exited without a close notice")

// shExitDetectGrace is how long the peer must stay silent after an exit
// command, apart from the echo of that command, before the session is closed.
var shExitDetectGrace = 4 * time.Second

func parseExitDetect(name string) (bool, error) {
	switch strings.ToLower(name) {
	case defaultExitDetect:
		return true, nil
	case noExitDetect:
		return false, nil
	}
	return false, usageErrorf("--exit-detect must be %s or %s", defaultExitDetect, noExitDetect)
}

func windowsExitHang(platform, version string) bool {
	if !strings.EqualFold(strings.TrimSpace(platform), "windows") {
		return false
	}
	v, ok := parseRustDeskVersion(version)
	if !ok {
		return false
	}
	return versionAtMost(v, [3]int{1, 5, 5})
}

func newInteractiveExitDetect(raw, enabled bool, platform, version string, trigger func()) *shExitDetect {
	if !raw || !enabled || !windowsExitHang(platform, version) {
		return nil
	}
	return newShExitDetect(shExitDetectGrace, trigger)
}

func parseRustDeskVersion(version string) ([3]int, bool) {
	var out [3]int
	version = strings.TrimPrefix(strings.TrimSpace(version), "v")
	if i := strings.IndexAny(version, "-+ "); i >= 0 {
		version = version[:i]
	}
	parts := strings.Split(version, ".")
	if len(parts) == 0 || parts[0] == "" {
		return out, false
	}
	for i := 0; i < 3 && i < len(parts); i++ {
		if parts[i] == "" {
			return out, false
		}
		for _, r := range parts[i] {
			if r < '0' || r > '9' {
				return out, false
			}
		}
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func versionAtMost(v, limit [3]int) bool {
	for i := 0; i < 3; i++ {
		if v[i] != limit[i] {
			return v[i] < limit[i]
		}
	}
	return true
}

// shExitDetect closes an interactive session when the user types a shell exit
// command and the peer stays silent because it never reports the exit. It only
// disarms on output that is not an echo of the typed command, so a shell prompt
// or any other response keeps the session open.
type shExitDetect struct {
	grace    time.Duration
	trigger  func()
	schedule func(time.Duration, func()) func() bool

	mu        sync.Mutex
	line      []byte
	esc       []byte
	armed     bool
	fired     bool
	echo      []byte
	echoPos   int
	stopTimer func() bool
	gen       uint64
}

func newShExitDetect(grace time.Duration, trigger func()) *shExitDetect {
	return &shExitDetect{grace: grace, trigger: trigger, schedule: func(d time.Duration, f func()) func() bool {
		return time.AfterFunc(d, f).Stop
	}}
}

func (d *shExitDetect) input(p []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, b := range p {
		d.feedLocked(b)
	}
}

// feedLocked decodes plain bytes plus the escape encodings Windows 11 console
// hosts and kitty/xterm-compatible terminals use for keys when raw mode is on.
func (d *shExitDetect) feedLocked(b byte) {
	if len(d.esc) > 0 {
		d.esc = append(d.esc, b)
		if len(d.esc) == 2 && d.esc[1] != '[' {
			d.controlLocked()
			d.esc = d.esc[:0]
			if b == 0x1b {
				d.esc = append(d.esc, 0x1b)
				return
			}
			d.byteLocked(b)
			return
		}
		if len(d.esc) >= 3 && b >= 0x40 && b <= 0x7e {
			seq := string(d.esc)
			d.esc = d.esc[:0]
			d.escapeSequenceLocked(seq)
			return
		}
		if len(d.esc) > 64 {
			d.esc = d.esc[:0]
			d.controlLocked()
		}
		return
	}
	if b == 0x1b {
		d.esc = append(d.esc[:0], 0x1b)
		return
	}
	d.byteLocked(b)
}

func (d *shExitDetect) byteLocked(b byte) {
	switch {
	case b == '\r' || b == '\n':
		if d.armed {
			switch {
			case len(d.line) == 0:
				d.resetTimerLocked()
			case isShellExitLine(d.line):
				d.armLocked(d.line)
			default:
				d.disarmLocked()
			}
		} else if isShellExitLine(d.line) {
			d.armLocked(d.line)
		}
		d.line = d.line[:0]
	case b == 0x7f || b == 0x08:
		if d.armed {
			d.disarmLocked()
		} else if len(d.line) > 0 {
			d.line = d.line[:len(d.line)-1]
		}
	case b >= 0x20 && b <= 0x7e:
		if d.armed {
			d.disarmLocked()
		}
		if len(d.line) < 64 {
			d.line = append(d.line, b)
		}
	default:
		d.controlLocked()
	}
}

func (d *shExitDetect) controlLocked() {
	if d.armed {
		d.disarmLocked()
	}
	d.line = d.line[:0]
}

func (d *shExitDetect) escapeSequenceLocked(seq string) {
	body := strings.TrimPrefix(seq, "\x1b[")
	if len(body) == 0 || body == seq {
		d.controlLocked()
		return
	}
	final := body[len(body)-1]
	params := body[:len(body)-1]
	switch final {
	case '_':
		d.win32InputLocked(params)
	case 'u':
		d.csiUInputLocked(params)
	case '~':
		if d.modifyOtherKeysLocked(params) {
			return
		}
		d.controlLocked()
	default:
		d.controlLocked()
	}
}

// win32-input-mode: CSI Vk;Sc;Uc;Kd;Cs;Rc _
func (d *shExitDetect) win32InputLocked(params string) {
	fields := strings.Split(params, ";")
	if len(fields) < 5 {
		d.controlLocked()
		return
	}
	vk, ok1 := intField(fields[0])
	uc, ok2 := intField(fields[2])
	kd, ok3 := intField(fields[3])
	cs, ok4 := intField(fields[4])
	if !ok1 || !ok2 || !ok3 || !ok4 {
		d.controlLocked()
		return
	}
	if kd == 0 {
		return
	}
	if cs&0x0f != 0 {
		d.controlLocked()
		return
	}
	if uc == 0 {
		switch vk {
		case 13, 10:
			d.byteLocked('\r')
		case 8:
			d.byteLocked(0x08)
		default:
			d.controlLocked()
		}
		return
	}
	d.keyCodeLocked(uc, false)
}

// CSI u: CSI codepoint[:...][;mods[:event]] u
func (d *shExitDetect) csiUInputLocked(params string) {
	fields := strings.Split(params, ";")
	if len(fields) == 0 {
		d.controlLocked()
		return
	}
	codeField := fields[0]
	if i := strings.IndexByte(codeField, ':'); i >= 0 {
		codeField = codeField[:i]
	}
	code, ok := intField(codeField)
	if !ok {
		d.controlLocked()
		return
	}
	mods, event := 1, 1
	if len(fields) > 1 {
		modField := fields[1]
		if i := strings.IndexByte(modField, ':'); i >= 0 {
			if e, ok := intField(modField[i+1:]); ok {
				event = e
			}
			modField = modField[:i]
		}
		if m, ok := intField(modField); ok {
			mods = m
		}
	}
	if event == 3 {
		return
	}
	bits := mods - 1
	if bits&^1 != 0 {
		d.controlLocked()
		return
	}
	d.keyCodeLocked(code, bits&1 != 0)
}

// xterm modifyOtherKeys: CSI 27;mods;code ~
func (d *shExitDetect) modifyOtherKeysLocked(params string) bool {
	fields := strings.Split(params, ";")
	if len(fields) != 3 || fields[0] != "27" {
		return false
	}
	mods, ok1 := intField(fields[1])
	code, ok2 := intField(fields[2])
	if !ok1 || !ok2 {
		return false
	}
	bits := mods - 1
	if bits&^1 != 0 {
		d.controlLocked()
		return true
	}
	d.keyCodeLocked(code, bits&1 != 0)
	return true
}

func (d *shExitDetect) keyCodeLocked(code int, shift bool) {
	switch {
	case code == 13 || code == 10:
		d.byteLocked('\r')
	case code == 8 || code == 127:
		d.byteLocked(0x08)
	case code >= 0x20 && code <= 0x7e:
		b := byte(code)
		if shift && b >= 'a' && b <= 'z' {
			b -= 'a' - 'A'
		}
		d.byteLocked(b)
	default:
		d.controlLocked()
	}
}

func intField(value string) (int, bool) {
	if value == "" {
		return 0, false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(value)
	if err != nil {
		return 0, false
	}
	return n, true
}

func (d *shExitDetect) observeOutput(p []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.armed {
		return
	}
	text := consoleEscape.ReplaceAllString(string(p), "")
	for i := 0; i < len(text); i++ {
		b := text[i]
		switch {
		case b == '\r' || b == '\n':
			d.resetTimerLocked()
		case b >= 0x20 && b <= 0x7e:
			if d.echoPos < len(d.echo) && lowerASCII(b) == d.echo[d.echoPos] {
				d.echoPos++
				d.resetTimerLocked()
			} else {
				d.disarmLocked()
				return
			}
		default:
			d.disarmLocked()
			return
		}
	}
}

func (d *shExitDetect) stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.disarmLocked()
}

func (d *shExitDetect) armLocked(line []byte) {
	echo := make([]byte, 0, len(line))
	for _, r := range strings.ToLower(strings.TrimSpace(string(line))) {
		if r >= 0x20 && r <= 0x7e {
			echo = append(echo, byte(r))
		}
	}
	d.echo = echo
	d.echoPos = 0
	d.armed = true
	d.resetTimerLocked()
}

func (d *shExitDetect) disarmLocked() {
	d.armed = false
	if d.stopTimer != nil {
		d.stopTimer()
		d.stopTimer = nil
	}
	d.gen++
}

func (d *shExitDetect) resetTimerLocked() {
	if d.stopTimer != nil {
		d.stopTimer()
		d.stopTimer = nil
	}
	d.gen++
	gen := d.gen
	d.stopTimer = d.schedule(d.grace, func() { d.expire(gen) })
}

func (d *shExitDetect) expire(gen uint64) {
	d.mu.Lock()
	if !d.armed || d.fired || gen != d.gen {
		d.mu.Unlock()
		return
	}
	d.fired = true
	d.armed = false
	d.stopTimer = nil
	trigger := d.trigger
	d.mu.Unlock()
	if trigger != nil {
		trigger()
	}
}

func lowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func isShellExitLine(line []byte) bool {
	fields := strings.Fields(strings.ToLower(string(line)))
	switch len(fields) {
	case 1:
		return fields[0] == "exit" || fields[0] == "logout"
	case 2:
		if fields[0] != "exit" {
			return false
		}
		digits := strings.TrimPrefix(fields[1], "-")
		if digits == "" {
			return false
		}
		for _, r := range digits {
			if r < '0' || r > '9' {
				return false
			}
		}
		return true
	}
	return false
}
