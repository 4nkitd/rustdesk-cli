package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"time"

	"github.com/4nkitd/rustdesk-cli/internal/hbb"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

const oneShotCommandTimeout = 5 * time.Minute

func newShCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sh [<ref>] [command]",
		Short: "remote shell session or command execution",
		Long:  "Open an interactive terminal (Ctrl+Q disconnects; see --disconnect-key), or run one command with POSIX sh (Linux/macOS) or Windows PowerShell. Use --script FILE --interpreter sh|powershell -- [args...] for a script. PTY output is merged; --json requires a command or script.",
		RunE:  runSh,
	}
	cmd.Flags().Duration("idle", 300*time.Millisecond, "ignored; completion requires a command status")
	_ = cmd.Flags().MarkDeprecated("idle", "use --command-timeout; output silence no longer ends commands")
	cmd.Flags().Duration("command-timeout", oneShotCommandTimeout, "maximum one-shot command duration after opening the terminal")
	cmd.Flags().Bool("stdin", false, "forward local standard input to a one-shot remote command (at most 1 MiB)")
	cmd.Flags().String("cd", "", "remote working directory for a one-shot command")
	cmd.Flags().StringArray("env", nil, "set a remote environment variable KEY=VALUE for a one-shot command (repeatable)")
	cmd.Flags().String("script", "", "UTF-8 local script file or - for stdin (64 KiB maximum)")
	cmd.Flags().String("interpreter", "", "required with --script: sh or powershell")
	cmd.Flags().String("disconnect-key", defaultDisconnectKey, "key that closes an interactive session locally: ctrl-<letter>, or none to send every key to the peer")
	cmd.Flags().String("exit-detect", defaultExitDetect, "close an interactive session when the remote shell exits without a close notice from affected Windows peers: auto or off")
	return cmd
}

func runSh(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	var peerID string
	var output boundedOutputWriter
	output.limit = maxExecOutputBytes
	opened := false
	dialing := false
	defer func() {
		r := commandResult(peerID, started, &output, opened, err)
		if !dialing && r.FailureKind == "transport" {
			r.FailureKind = "local"
		}
		err = finishAudit(cmd, started, AuditEvent{Action: "sh", PeerID: peerID, Server: getServerFlag(cmd), ExitCode: r.ExitCode}, err)
		if isJSONFlag(cmd) {
			if err != nil && r.Success {
				r.Success = false
				r.FailureKind = "audit"
				r.Error = err.Error()
			}
			if e := json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
				Version int `json:"version"`
				execHostResult
			}{1, r}); e != nil {
				err = fmt.Errorf("write result: %w", e)
			}
		}
	}()
	file, _ := cmd.Flags().GetString("script")
	if flagBoolTrue(cmd, "password-stdin") && (file == "-" || flagBoolTrue(cmd, "stdin")) || file == "-" && flagBoolTrue(cmd, "stdin") {
		return usageErrorf("stdin may be used only once")
	}
	if err := enforcePolicyOperation(cmd, "exec"); err != nil {
		return err
	}
	peerID, password, remArgs, err := resolveTarget(cmd, args)
	if err != nil {
		return err
	}
	ctx, stop := signalContext(cmd.Context())
	defer stop()
	opts, err := dialOptsChecked(cmd, peerID, password, pb.ConnType_TERMINAL)
	if err != nil {
		return err
	}
	opts.Context = ctx

	rawEnv, _ := cmd.Flags().GetStringArray("env")
	oneShotFlags := cmd.Flags().Changed("stdin") || cmd.Flags().Changed("cd") || len(rawEnv) > 0
	interactive := len(remArgs) == 0 && !cmd.Flags().Changed("script")
	var (
		command     string
		timeout     time.Duration
		commandOpts shCommandOptions
	)
	keyName, _ := cmd.Flags().GetString("disconnect-key")
	disconnectKey, err := parseDisconnectKey(keyName)
	if err != nil {
		return err
	}
	exitDetectName, _ := cmd.Flags().GetString("exit-detect")
	exitDetect, err := parseExitDetect(exitDetectName)
	if err != nil {
		return err
	}
	if interactive {
		if oneShotFlags || isJSONFlag(cmd) || cmd.Flags().Changed("interpreter") {
			return usageErrorf("--json, --stdin, --cd, --interpreter and --env require a remote command or script")
		}
	} else {
		if cmd.Flags().Changed("disconnect-key") {
			return usageErrorf("--disconnect-key applies only to an interactive session")
		}
		if cmd.Flags().Changed("exit-detect") {
			return usageErrorf("--exit-detect applies only to an interactive session")
		}
		command = strings.Join(remArgs, " ")
		timeout, _ = cmd.Flags().GetDuration("command-timeout")
		if timeout <= 0 {
			return usageErrorf("--command-timeout must be greater than zero")
		}
		commandOpts, err = shOptionsFromFlags(cmd)
		if err != nil {
			return err
		}
		if cmd.Flags().Changed("script") {
			command, err = loadScript(cmd, file, remArgs, &commandOpts)
			if err != nil {
				return err
			}
		} else if cmd.Flags().Changed("interpreter") {
			return usageErrorf("--interpreter requires --script")
		}
		if strings.ContainsRune(command, 0) {
			return fmt.Errorf("shell command cannot contain NUL bytes")
		}
		if flagBoolTrue(cmd, "stdin") {
			data, err := readShStdin(cmd.InOrStdin())
			if err != nil {
				return err
			}
			commandOpts.Stdin = data
			commandOpts.HasStdin = true
		}
	}
	if err := writeAuditEvent(cmd, AuditEvent{
		Action:  "sh",
		PeerID:  peerID,
		Server:  getServerFlag(cmd),
		Outcome: "started",
	}); err != nil {
		return err
	}
	dialing = true
	if interactive {
		err := runShInteractiveContext(ctx, opts, disconnectKey, exitDetect)
		if err == errShDisconnect {
			fmt.Fprintf(cmd.ErrOrStderr(), "\ndisconnected from %s\n", hbb.PrintableText(peerID))
			return nil
		}
		if err == errShExitDetect {
			fmt.Fprintf(cmd.ErrOrStderr(), "\nremote shell exited without a close notice (RustDesk issue #17870); closed %s locally\n", hbb.PrintableText(peerID))
			return nil
		}
		return err
	}
	out := cmd.OutOrStdout()
	if isJSONFlag(cmd) || commandOpts.Interpreter != "" {
		out = &output
	}
	err = runShOneShotWithOptions(ctx, opts, command, commandOpts, timeout, out, func() { opened = true })
	if !isJSONFlag(cmd) && commandOpts.Interpreter != "" {
		if _, e := io.WriteString(cmd.OutOrStdout(), output.String()); e != nil {
			return e
		}
	}
	return err
}

func shOptionsFromFlags(cmd *cobra.Command) (shCommandOptions, error) {
	var opts shCommandOptions
	if cmd.Flags().Changed("cd") {
		dir, _ := cmd.Flags().GetString("cd")
		if strings.ContainsRune(dir, 0) {
			return shCommandOptions{}, usageErrorf("--cd must not contain NUL bytes")
		}
		opts.Dir = dir
		opts.HasDir = true
	}
	rawEnv, _ := cmd.Flags().GetStringArray("env")
	for _, raw := range rawEnv {
		env, err := parseShEnvAssignment(raw)
		if err != nil {
			return shCommandOptions{}, err
		}
		opts.Env = append(opts.Env, env)
	}
	return opts, nil
}

func readShStdin(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxShStdinBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read stdin: %w", err)
	}
	if len(data) > maxShStdinBytes {
		return nil, usageErrorf("--stdin exceeds %d bytes", maxShStdinBytes)
	}
	return data, nil
}

func runShInteractiveContext(ctx context.Context, opts hbb.DialOpts, disconnectKey *regexp.Regexp, exitDetect bool) error {
	stdoutFd := int(os.Stdout.Fd())
	cols, rows, err := term.GetSize(stdoutFd)
	if err != nil || cols <= 0 || rows <= 0 {
		cols = 80
		rows = 24
	}

	ts, err := hbb.OpenTerminal(opts, uint32(rows), uint32(cols))
	if err != nil {
		return err
	}
	defer ts.Close()
	stop := context.AfterFunc(ctx, func() { ts.Close() })
	defer stop()
	defer prepareShOutput(os.Stdout)()
	stdinFd := int(os.Stdin.Fd())
	oldState, err := term.MakeRaw(stdinFd)
	raw := err == nil
	var screen altScreenTracker
	if raw {
		defer func() {
			if term.IsTerminal(stdoutFd) {
				_, _ = io.WriteString(os.Stdout, screen.reset())
			}
			term.Restore(stdinFd, oldState)
		}()
	}

	sigCh := make(chan os.Signal, 1)
	notifySigwinch(sigCh)
	defer signal.Stop(sigCh)
	done := make(chan struct{})
	defer close(done)

	go func() {
		for {
			select {
			case <-done:
				return
			case <-sigCh:
				if c, r, err := term.GetSize(stdoutFd); err == nil && c > 0 && r > 0 {
					_ = ts.Resize(uint32(r), uint32(c))
				}
			}
		}
	}()

	inputErr := make(chan error, 1)
	inputCtx, cancelInput := context.WithCancel(ctx)
	defer cancelInput()
	stopInput := func(err error) {
		if err == nil || err == io.EOF {
			return
		}
		select {
		case inputErr <- err:
		default:
		}
		ts.Close()
	}
	var input io.Writer = ts
	detector := newInteractiveExitDetect(raw, exitDetect, ts.Platform(), ts.PeerVersion(), func() { stopInput(errShExitDetect) })
	if detector != nil {
		defer detector.stop()
	}
	if raw && (disconnectKey != nil || detector != nil) {
		queue := newShInputQueue(disconnectKey, detector)
		input = queue
		go func() { stopInput(queue.forward(inputCtx, ts)) }()
	}
	go func() { stopInput(copyShInput(inputCtx, os.Stdin, input)) }()

	buf := make([]byte, 4096)
	for {
		n, err := ts.Read(buf)
		if n > 0 {
			screen.observe(buf[:n])
			if detector != nil {
				detector.observeOutput(buf[:n])
			}
			if _, werr := os.Stdout.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			select {
			case input := <-inputErr:
				return input
			default:
			}
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func runShOneShotContext(ctx context.Context, opts hbb.DialOpts, command string, timeout time.Duration, output io.Writer) error {
	return runShOneShotWithOptions(ctx, opts, command, shCommandOptions{}, timeout, output, nil)
}

func runShOneShotWithOptions(ctx context.Context, opts hbb.DialOpts, command string, commandOpts shCommandOptions, timeout time.Duration, output io.Writer, onOpen func()) error {
	if timeout <= 0 {
		return usageErrorf("--command-timeout must be greater than zero")
	}
	if err := validateShCommandOptions(command, commandOpts); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	cols, rows, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil || cols <= 0 || rows <= 0 {
		cols = 80
		rows = 24
	}

	ts, err := hbb.OpenTerminal(opts, uint32(rows), uint32(max(cols, 120)))
	if err != nil {
		return err
	}
	defer ts.Close()
	if onOpen != nil {
		onOpen()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ts.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { ts.Close() })
	defer stop()
	err = executeTerminal(ts, ts.Platform(), output, command, commandOpts)
	var status *CommandExitError
	if ctx.Err() != nil && err != nil && !errors.As(err, &status) {
		return ctx.Err()
	}
	var terminalStatus *hbb.TerminalExitError
	if errors.As(err, &terminalStatus) {
		return errors.New("terminal exited before command completion was confirmed")
	}
	return err
}

func executeTerminal(ts io.ReadWriter, platform string, out io.Writer, command string, opts shCommandOptions) error {
	switch strings.ToLower(platform) {
	case "windows":
		if opts.Interpreter == "sh" {
			return errUnsupportedShell
		}
		return executePowerShell(ts, out, command, opts)
	case "linux", "mac os", "macos":
		if opts.Interpreter == "powershell" {
			return errUnsupportedShell
		}
		return executeShCommandWithOptions(ts, out, command, opts)
	default:
		return errUnsupportedShell
	}
}
