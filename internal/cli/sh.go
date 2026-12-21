package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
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
		Long:  "Open an interactive remote terminal, or run a command using POSIX sh on Linux/macOS.\nOne-shot completion and exit status are confirmed by the command, not output silence.",
		RunE:  runSh,
	}
	cmd.Flags().Duration("idle", 300*time.Millisecond, "ignored; completion requires a command status")
	_ = cmd.Flags().MarkDeprecated("idle", "use --command-timeout; output silence no longer ends commands")
	cmd.Flags().Duration("command-timeout", oneShotCommandTimeout, "maximum one-shot command duration after opening the terminal")
	cmd.Flags().Bool("stdin", false, "forward local standard input to a one-shot remote command (at most 1 MiB)")
	cmd.Flags().String("cd", "", "remote working directory for a one-shot command")
	cmd.Flags().StringArray("env", nil, "set a remote environment variable KEY=VALUE for a one-shot command (repeatable)")
	return cmd
}

func runSh(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	var peerID string
	defer func() {
		err = finishAudit(cmd, started, AuditEvent{Action: "sh", PeerID: peerID, Server: getServerFlag(cmd)}, err)
	}()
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
	interactive := len(remArgs) == 0
	var (
		command     string
		timeout     time.Duration
		commandOpts shCommandOptions
	)
	if interactive {
		if oneShotFlags {
			return usageErrorf("--stdin, --cd, and --env require a remote command")
		}
	} else {
		command = strings.Join(remArgs, " ")
		timeout, _ = cmd.Flags().GetDuration("command-timeout")
		if timeout <= 0 {
			return usageErrorf("--command-timeout must be greater than zero")
		}
		commandOpts, err = shOptionsFromFlags(cmd)
		if err != nil {
			return err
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
	if interactive {
		return runShInteractiveContext(ctx, opts)
	}
	return runShOneShotWithOptions(ctx, opts, command, commandOpts, timeout, cmd.OutOrStdout(), nil)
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

func runShInteractiveContext(ctx context.Context, opts hbb.DialOpts) error {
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
	stdinFd := int(os.Stdin.Fd())
	oldState, err := term.MakeRaw(stdinFd)
	if err == nil {
		defer term.Restore(stdinFd, oldState)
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
	go func() {
		if err := copyShInput(inputCtx, os.Stdin, ts); err != nil && err != io.EOF {
			inputErr <- err
			ts.Close()
		}
	}()

	buf := make([]byte, 4096)
	for {
		n, err := ts.Read(buf)
		if n > 0 {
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

	ts, err := hbb.OpenTerminal(opts, uint32(rows), uint32(cols))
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
	switch strings.ToLower(ts.Platform()) {
	case "linux", "mac os", "macos":
	default:
		return fmt.Errorf("one-shot commands require a POSIX shell on Linux/macOS; peer platform is %q", ts.Platform())
	}
	if err := ts.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { ts.Close() })
	defer stop()
	err = executeShCommandWithOptions(ts, output, command, commandOpts)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}
