package cli

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

const (
	maxShStdinBytes   = 1 << 20
	shStdinLineLength = 512
)

var shEnvKeyPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

type shEnvVar struct {
	Key   string
	Value string
}

type shCommandOptions struct {
	Interpreter string
	Args        []string
	Dir         string
	HasDir      bool
	Env         []shEnvVar
	Stdin       []byte
	HasStdin    bool
}

type CommandExitError struct {
	Code int
}

func (e *CommandExitError) Error() string {
	return fmt.Sprintf("remote command exited with status %d", e.Code)
}

func (e *CommandExitError) ExitCode() int { return e.Code }

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }

func parseShEnvAssignment(raw string) (shEnvVar, error) {
	if strings.ContainsRune(raw, 0) {
		return shEnvVar{}, usageErrorf("--env must not contain NUL bytes")
	}
	key, value, ok := strings.Cut(raw, "=")
	if !ok || key == "" {
		return shEnvVar{}, usageErrorf("--env must be KEY=VALUE")
	}
	if !shEnvKeyPattern.MatchString(key) {
		return shEnvVar{}, usageErrorf("--env key %q must match [A-Za-z_][A-Za-z0-9_]*", key)
	}
	return shEnvVar{Key: key, Value: value}, nil
}

func validateShCommandOptions(command string, opts shCommandOptions) error {
	if strings.ContainsRune(command, 0) {
		return fmt.Errorf("shell command cannot contain NUL bytes")
	}
	if opts.HasDir && strings.ContainsRune(opts.Dir, 0) {
		return fmt.Errorf("working directory cannot contain NUL bytes")
	}
	for _, env := range opts.Env {
		if !shEnvKeyPattern.MatchString(env.Key) {
			return fmt.Errorf("invalid environment variable name %q", env.Key)
		}
		if strings.ContainsRune(env.Value, 0) {
			return fmt.Errorf("environment variable %s cannot contain NUL bytes", env.Key)
		}
	}
	return nil
}

func shEnvAssignments(env []shEnvVar) string {
	var b strings.Builder
	for _, e := range env {
		b.WriteString(e.Key)
		b.WriteByte('=')
		b.WriteString(shQuote(e.Value))
		b.WriteByte(' ')
	}
	return b.String()
}

func shCommandScript(command, token string) string {
	// Encoded delimiters cannot be mistaken for completion when the PTY echoes input.
	script := "stty -echo; printf '\\036" + token + ":start\\037'; sh -c " + shQuote(command) +
		"; rdcli_status=$?; printf '\\036" + token + ":exit:%d\\037' \"$rdcli_status\""
	return "sh -c " + shQuote(script) + "\r\n"
}

func shBase64Heredoc(data []byte, delimiter string) string {
	encoded := base64.StdEncoding.EncodeToString(data)
	var script strings.Builder
	script.WriteString("rdcli_b64=$(cat <<'")
	script.WriteString(delimiter)
	script.WriteString("'\n")
	for len(encoded) > 0 {
		n := shStdinLineLength
		if len(encoded) < n {
			n = len(encoded)
		}
		script.WriteString(encoded[:n])
		script.WriteByte('\n')
		encoded = encoded[n:]
	}
	script.WriteString(delimiter)
	script.WriteString("\n); ")
	return script.String()
}

const shBase64DecoderProbe = "rdcli_dec=''; " +
	"if printf 'QQ==' | base64 -d >/dev/null 2>&1; then rdcli_dec='base64 -d'; " +
	"elif printf 'QQ==' | base64 -D >/dev/null 2>&1; then rdcli_dec='base64 -D'; " +
	"elif printf 'QQ==' | base64 --decode >/dev/null 2>&1; then rdcli_dec='base64 --decode'; fi; "

func shCDTarget(dir string) string {
	if dir == "" || strings.HasPrefix(dir, "/") {
		return dir
	}
	return "./" + dir
}

func shInnerScriptWithOptions(command, token string, opts shCommandOptions) string {
	var script strings.Builder
	if opts.HasStdin || opts.Interpreter != "" {
		script.WriteString("stty -echo </dev/tty 2>/dev/null || true\n")
	} else {
		script.WriteString("stty -echo\n")
	}
	script.WriteString("printf '\\036" + token + ":start\\037'\n")
	if opts.Interpreter != "" {
		script.WriteString(shBase64Heredoc([]byte(command), "RDCLI_SOURCE_"+token))
		script.WriteString(shBase64DecoderProbe)
		script.WriteString(`
rdcli_source_ok=no
if [ -n "$rdcli_dec" ]; then
 rdcli_source=$(printf '%s\n' "$rdcli_b64" | $rdcli_dec && printf .) && {
  rdcli_source=${rdcli_source%.}
  if command -v sha256sum >/dev/null; then rdcli_hash=sha256sum; else rdcli_hash='shasum -a 256'; fi
  rdcli_actual=$(printf '%s' "$rdcli_source" | $rdcli_hash) &&
   [ "${rdcli_actual%% *}" = '` + fmt.Sprintf("%x", sha256.Sum256([]byte(command))) + `' ] && rdcli_source_ok=yes
 }
fi
`)
	}
	if opts.HasStdin {
		// The delimiter contains "_" and "-", which cannot occur in standard
		// base64, so it is unique and cannot collide with the encoded payload.
		delimiter := "RDCLI_STDIN_" + token
		script.WriteString(shBase64Heredoc(opts.Stdin, delimiter))
		script.WriteByte('\n')
		script.WriteString(shBase64DecoderProbe)
		script.WriteByte('\n')
	}
	script.WriteString("(\n")
	if opts.HasDir {
		script.WriteString("cd " + shQuote(shCDTarget(opts.Dir)) + " || exit $?\n")
	}
	// Assignments prefix the remote command only, so --env cannot overwrite
	// the wrapper's own decoder/base64/status variables in this shell.
	assignments := shEnvAssignments(opts.Env)
	invoke := "sh -c " + shQuote(command)
	if opts.Interpreter != "" {
		script.WriteString("[ \"$rdcli_source_ok\" = yes ] || { printf 'rdcli: script verification failed\\n' >&2; exit 125; }\n")
		invoke = `sh -c "$rdcli_source" rdcli-script`
		for _, arg := range opts.Args {
			invoke += " " + shQuote(arg)
		}
		if !opts.HasStdin {
			invoke += " </dev/null"
		}
	}
	if opts.HasStdin {
		script.WriteString("if [ -n \"$rdcli_dec\" ]; then\n")
		script.WriteString("printf '%s\\n' \"$rdcli_b64\" | $rdcli_dec | " + assignments + invoke + "\n")
		script.WriteString("else\n")
		script.WriteString("printf 'rdcli: base64 decoder is unavailable\\n' >&2\n")
		script.WriteString("exit 1\n")
		script.WriteString("fi\n")
	} else {
		script.WriteString(assignments + invoke + "\n")
	}
	script.WriteString(")\n")
	script.WriteString("rdcli_status=$?\n")
	script.WriteString("printf '\\036" + token + ":exit:%d\\037' \"$rdcli_status\"")
	return script.String()
}

func shOuterHeredocDelimiter(token, inner string) string {
	base := "RDCLI_SCRIPT_" + token
	delimiter := base
	for suffix := 1; shScriptHasLine(inner, delimiter); suffix++ {
		delimiter = fmt.Sprintf("%s_%d", base, suffix)
	}
	return delimiter
}

func shScriptHasLine(script, line string) bool {
	for _, candidate := range strings.Split(script, "\n") {
		if candidate == line {
			return true
		}
	}
	return false
}

func shCommandScriptWithOptions(command, token string, opts shCommandOptions) string {
	if !opts.HasDir && len(opts.Env) == 0 && !opts.HasStdin && opts.Interpreter == "" {
		return shCommandScript(command, token)
	}
	inner := shInnerScriptWithOptions(command, token, opts)
	if !opts.HasStdin && opts.Interpreter == "" {
		return "sh -c " + shQuote(inner) + "\r\n"
	}
	// Send the script as a heredoc so no single large argument or PTY input
	// line is needed; every generated line stays within shStdinLineLength.
	delimiter := shOuterHeredocDelimiter(token, inner)
	return "sh <<'" + delimiter + "'\n" + inner + "\n" + delimiter + "\r\n"
}

func executeShCommand(terminal io.ReadWriter, output io.Writer, command string) error {
	return executeShCommandWithOptions(terminal, output, command, shCommandOptions{})
}

func executeShCommandWithOptions(terminal io.ReadWriter, output io.Writer, command string, opts shCommandOptions) error {
	if err := validateShCommandOptions(command, opts); err != nil {
		return err
	}
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	token := "rdcli-" + hex.EncodeToString(nonce[:])
	script := shCommandScriptWithOptions(command, token, opts)
	if n, err := io.WriteString(terminal, script); err != nil {
		return fmt.Errorf("send remote command: %w", err)
	} else if n != len(script) {
		return io.ErrShortWrite
	}
	return readShCompletion(terminal, output, token)
}

func readShCompletion(input io.Reader, output io.Writer, token string) error {
	start := []byte("\x1e" + token + ":start\x1f")
	end := []byte("\x1e" + token + ":exit:")
	var pending []byte
	started := false
	buf := make([]byte, 4096)
	write := func(data []byte) error {
		n, err := output.Write(data)
		if err == nil && n != len(data) {
			err = io.ErrShortWrite
		}
		return err
	}
	for {
		n, readErr := input.Read(buf)
		pending = append(pending, buf[:n]...)
		if !started {
			if i := bytes.Index(pending, start); i >= 0 {
				pending = pending[i+len(start):]
				started = true
			} else if len(pending) >= len(start) {
				pending = pending[len(pending)-len(start)+1:]
			}
		}
		if started {
			if i := bytes.Index(pending, end); i >= 0 {
				if err := write(pending[:i]); err != nil {
					return err
				}
				pending = pending[i:]
				status := pending[len(end):]
				if j := bytes.IndexByte(status, '\x1f'); j >= 0 {
					code, err := strconv.Atoi(string(status[:j]))
					if err != nil || j == 0 || j > 3 || code < 0 || code > 255 || bytes.IndexFunc(status[:j], func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
						return fmt.Errorf("invalid remote command completion status")
					}
					if code != 0 {
						return &CommandExitError{Code: code}
					}
					return nil
				}
				if len(status) > 3 {
					return fmt.Errorf("invalid remote command completion status")
				}
			} else {
				count := len(pending)
				if i := bytes.LastIndexByte(pending, end[0]); i >= 0 && bytes.HasPrefix(end, pending[i:]) {
					count = i
				}
				if err := write(pending[:count]); err != nil {
					return err
				}
				pending = pending[count:]
			}
		}
		if readErr != nil {
			if started {
				if err := write(pending); err != nil {
					return err
				}
			}
			return fmt.Errorf("remote command ended before completion was confirmed: %w", readErr)
		}
	}
}
