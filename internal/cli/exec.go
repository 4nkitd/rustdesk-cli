package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/4nkitd/rustdesk-cli/internal/config"
	"github.com/4nkitd/rustdesk-cli/internal/hbb"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"

	"github.com/spf13/cobra"
)

const (
	defaultExecParallel = 4
	minExecParallel     = 1
	maxExecParallel     = 32
	maxExecPeerIDLength = 256
	maxExecOutputBytes  = 1 << 20
)

var errExecConnectTimeout = errors.New("exec connect timeout")

type execPeer struct {
	ID            string
	Password      string
	AllowInsecure bool
}

type execHostResult struct {
	Completion  string `json:"completion"`
	FailureKind string `json:"failure_kind,omitempty"`
	Truncated   bool   `json:"truncated"`
	Merged      bool   `json:"merged"`
	ID          string `json:"id"`
	Success     bool   `json:"success"`
	ExitCode    *int   `json:"exit_code,omitempty"`
	Output      string `json:"output"`
	Error       string `json:"error,omitempty"`
	DurationMs  int64  `json:"duration_ms"`
}

func intPtr(value int) *int { return &value }

type boundedOutputWriter struct {
	truncated bool
	buf       bytes.Buffer
	limit     int
}

func (w *boundedOutputWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	remaining := w.limit - w.buf.Len()
	if len(p) > remaining {
		w.truncated = true
	}
	if remaining <= 0 {
		return 0, fmt.Errorf("output exceeded %d bytes", w.limit)
	}
	if len(p) > remaining {
		n, _ := w.buf.Write(p[:remaining])
		return n, fmt.Errorf("output exceeded %d bytes", w.limit)
	}
	return w.buf.Write(p)
}

func (w *boundedOutputWriter) String() string { return w.buf.String() }

type execSummaryJSON struct {
	Error   string           `json:"error,omitempty"`
	Version int              `json:"version"`
	Success bool             `json:"success"`
	Results []execHostResult `json:"results"`
}

type execPolicyTargetError struct {
	peerID string
	err    error
}

func (e *execPolicyTargetError) Error() string { return e.err.Error() }
func (e *execPolicyTargetError) Unwrap() error { return e.err }

type execDialBase struct {
	Server      string
	OTP         string
	Key         string
	Token       string
	ForceRelay  bool
	Yes         bool
	Timeout     time.Duration
	TrustDevice bool
	cmd         *cobra.Command
}

type execHostExecutor func(parent context.Context, base execDialBase, host execPeer, password, command string, commandTimeout time.Duration) execHostResult

type execOnlineChecker func(server string, peerIDs []string, timeout time.Duration) (map[string]bool, error)

func newExecCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "exec [<flags>] -- <command...>",
		Short: "run a command on selected machines",
		Long:  "Run a command via POSIX sh (Linux/macOS) or Windows PowerShell and report each host's result in deterministic ID order.",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) == 0 {
				return usageErrorf("usage: rdcli exec [<flags>] -- <command...>")
			}
			return nil
		},
		RunE: runExec,
	}
	cmd.Flags().StringArray("target", nil, "machine reference (id, name, or tag); repeatable")
	cmd.Flags().StringArray("tag", nil, "select machines by tag (case-insensitive); repeatable")
	cmd.Flags().Bool("online", false, "only include online tag-selected machines")
	cmd.Flags().Int("parallel", defaultExecParallel, "maximum concurrent hosts (1-32)")
	cmd.Flags().Duration("command-timeout", oneShotCommandTimeout, "maximum command duration per host after opening the terminal")
	return cmd
}

func runExec(cmd *cobra.Command, args []string) error {
	return runExecWith(cmd, args, runExecHost)
}

func runExecWith(cmd *cobra.Command, args []string, execute execHostExecutor) (err error) {
	printed := false
	defer func() {
		if !printed {
			err = emitJSONError(cmd, err)
		}
	}()

	if len(args) == 0 {
		return usageErrorf("usage: rdcli exec [<flags>] -- <command...>")
	}
	command := strings.Join(args, " ")
	if strings.ContainsRune(command, 0) {
		return usageErrorf("shell command cannot contain NUL bytes")
	}
	parallel, _ := cmd.Flags().GetInt("parallel")
	if parallel < minExecParallel || parallel > maxExecParallel {
		return usageErrorf("--parallel must be between %d and %d", minExecParallel, maxExecParallel)
	}
	commandTimeout, _ := cmd.Flags().GetDuration("command-timeout")
	if commandTimeout <= 0 {
		return usageErrorf("--command-timeout must be greater than zero")
	}
	targets, _ := cmd.Flags().GetStringArray("target")
	tags, _ := cmd.Flags().GetStringArray("tag")
	onlineOnly, _ := cmd.Flags().GetBool("online")

	if err := enforcePolicyOperation(cmd, "exec"); err != nil {
		return execPolicyDeniedAudit(cmd, "", getServerFlag(cmd), err)
	}
	if isYesFlag(cmd) {
		if err := enforcePolicyOperation(cmd, "insecure"); err != nil {
			return execPolicyDeniedAudit(cmd, "", getServerFlag(cmd), err)
		}
	}
	trustDevice := isTrustDeviceFlag(cmd)
	if trustDevice {
		if err := enforcePolicyOperation(cmd, "config_write"); err != nil {
			return execPolicyDeniedAudit(cmd, "", getServerFlag(cmd), err)
		}
	}
	selectionServer := getServerFlag(cmd)
	if err := writeAuditEvent(cmd, AuditEvent{
		Action:  "exec",
		Server:  selectionServer,
		Outcome: "started",
	}); err != nil {
		return fmt.Errorf("exec: audit: %w", err)
	}
	peers, err := selectExecPeers(cmd, targets, tags, onlineOnly)
	if err != nil {
		peerID := ""
		outcome := "failure"
		if isPolicyError(err) {
			outcome = "denied"
			var targetErr *execPolicyTargetError
			if errors.As(err, &targetErr) {
				peerID = targetErr.peerID
			}
		}
		auditErr := writeAuditEvent(cmd, AuditEvent{
			Action:  "exec",
			PeerID:  peerID,
			Server:  selectionServer,
			Outcome: outcome,
			Error:   err.Error(),
		})
		if auditErr != nil {
			return fmt.Errorf("%w (audit: %v)", err, auditErr)
		}
		return err
	}
	if trustDevice {
		if peerID, err := validateExecTrustedTargets(peers); err != nil {
			auditErr := writeAuditEvent(cmd, AuditEvent{
				Action:  "exec",
				PeerID:  peerID,
				Server:  selectionServer,
				Outcome: "failure",
				Error:   err.Error(),
			})
			if auditErr != nil {
				return fmt.Errorf("%w (audit: %v)", err, auditErr)
			}
			return err
		}
	}
	overridePassword, useOverride, err := resolveExecPassword(cmd)
	if err != nil {
		return err
	}
	base := execDialBase{
		Server:      getServerFlag(cmd),
		OTP:         getOTPFlag(cmd),
		Key:         getKeyFlag(cmd),
		Token:       getTokenFlag(cmd),
		ForceRelay:  isRelayFlag(cmd),
		Yes:         isYesFlag(cmd),
		Timeout:     getTimeoutFlag(cmd),
		TrustDevice: trustDevice,
		cmd:         cmd,
	}

	ctx, stop := signalContext(cmd.Context())
	defer stop()

	for _, peer := range peers {
		if err := writeAuditEvent(cmd, AuditEvent{
			Action:  "exec",
			PeerID:  peer.ID,
			Server:  base.Server,
			Outcome: "started",
		}); err != nil {
			return fmt.Errorf("exec: audit: %w", err)
		}
	}

	results := make([]execHostResult, len(peers))
	jobs := make(chan int, len(peers))
	for i := range peers {
		jobs <- i
	}
	close(jobs)
	workers := parallel
	if workers > len(peers) {
		workers = len(peers)
	}
	var (
		wg       sync.WaitGroup
		auditMu  sync.Mutex
		auditErr error
	)
	recordAuditFailure := func(err error) {
		if err == nil {
			return
		}
		auditMu.Lock()
		if auditErr == nil {
			auditErr = err
		}
		auditMu.Unlock()
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				peer := peers[i]
				password := peer.Password
				if useOverride {
					password = overridePassword
				}
				result := execute(ctx, base, peer, password, command, commandTimeout)
				results[i] = result
				event := execCompletionAuditEvent(base.Server, result)
				recordAuditFailure(writeAuditEvent(cmd, event))
			}
		}()
	}
	wg.Wait()

	success := true
	for _, result := range results {
		if !result.Success || (result.ExitCode != nil && *result.ExitCode != 0) {
			success = false
			break
		}
	}
	if isJSONFlag(cmd) {
		summary := execSummaryJSON{Version: 1, Success: success && auditErr == nil, Results: results}
		if auditErr != nil {
			summary.Error = "exec: completion audit failed"
		}
		printed = true
		if err := json.NewEncoder(cmd.OutOrStdout()).Encode(summary); err != nil {
			return fmt.Errorf("exec: write results: %w", err)
		}
	} else if err := writeExecHuman(cmd, results); err != nil {
		return fmt.Errorf("exec: write results: %w", err)
	}
	if auditErr != nil {
		return fmt.Errorf("exec: audit: %w", auditErr)
	}
	if !success {
		return &SilentExitError{Code: 1}
	}
	return nil
}

func execCompletionAuditEvent(server string, result execHostResult) AuditEvent {
	outcome := "failure"
	errorText := result.Error
	if result.Success {
		outcome = "success"
		errorText = ""
	}
	return AuditEvent{
		Action:     "exec",
		PeerID:     result.ID,
		Server:     server,
		Outcome:    outcome,
		ExitCode:   result.ExitCode,
		Error:      errorText,
		DurationMS: result.DurationMs,
	}
}

func execPolicyDeniedAudit(cmd *cobra.Command, peerID, server string, policyErr error) error {
	auditErr := writeAuditEvent(cmd, AuditEvent{
		Action:  "exec",
		PeerID:  peerID,
		Server:  server,
		Outcome: "denied",
		Error:   policyErr.Error(),
	})
	if auditErr != nil {
		return fmt.Errorf("%w (audit: %v)", policyErr, auditErr)
	}
	return policyErr
}

func resolveExecPassword(cmd *cobra.Command) (string, bool, error) {
	password, err := resolvePasswordFlag(cmd)
	if err != nil {
		return "", false, err
	}
	if password != "" || passwordExplicit(cmd) || os.Getenv("RDC_PASSWORD") != "" {
		return password, true, nil
	}
	return "", false, nil
}

func selectExecPeers(cmd *cobra.Command, targets, tags []string, onlineOnly bool) ([]execPeer, error) {
	return selectExecPeersWith(cmd, targets, tags, onlineOnly, hbb.BatchOnline)
}

func selectExecPeersWith(cmd *cobra.Command, targets, tags []string, onlineOnly bool, onlineCheck execOnlineChecker) ([]execPeer, error) {
	if len(targets) == 0 && len(tags) == 0 {
		return nil, usageErrorf("exec requires at least one --target or --tag selector")
	}
	for _, tag := range tags {
		if err := validateTag(tag); err != nil {
			return nil, err
		}
	}
	cfg, err := config.Load()
	if err != nil {
		return nil, fmt.Errorf("exec: config: %w", err)
	}
	if err := enforcePolicyServer(cmd, getServerFlag(cmd)); err != nil {
		return nil, err
	}
	selected := make(map[string]bool)
	passwords := make(map[string]string)
	for _, ref := range targets {
		id, password, err := ResolveRef(cfg, ref)
		if err != nil {
			return nil, err
		}
		if err := validateExecPeerID(id); err != nil {
			return nil, err
		}
		if err := checkExecPolicyTarget(cmd, cfg, id); err != nil {
			return nil, err
		}
		selected[id] = true
		passwords[id] = password
	}
	if len(tags) > 0 {
		if err := enforcePolicyAPIServer(cmd, cfg.APIServer); err != nil {
			return nil, err
		}
		source, err := hbb.NewDeviceSource(cfg)
		if err != nil {
			return nil, fmt.Errorf("exec: address book: %w", err)
		}
		devices, err := source.List()
		if err != nil {
			return nil, fmt.Errorf("exec: address book: %w", err)
		}
		tagIDs := make(map[string]bool)
		for _, device := range devices {
			if !matchesAnyExecTag(device.Tags, tags) {
				continue
			}
			if err := validateExecPeerID(device.ID); err != nil {
				return nil, err
			}
			if err := checkExecPolicyTarget(cmd, cfg, device.ID); err != nil {
				return nil, err
			}
			tagIDs[device.ID] = true
		}
		if onlineOnly && len(tagIDs) > 0 {
			ids := sortedExecIDs(tagIDs)
			online, err := onlineCheck(resolveServer(cmd, cfg), ids, getTimeoutFlag(cmd))
			if err != nil {
				return nil, fmt.Errorf("exec: online check: %w", err)
			}
			for _, id := range ids {
				if !online[id] {
					delete(tagIDs, id)
				}
			}
		}
		for id := range tagIDs {
			selected[id] = true
			if _, ok := passwords[id]; !ok {
				passwords[id] = cfg.Peers[id].Password
			}
		}
	}
	if len(selected) == 0 {
		return nil, usageErrorf("exec: no machines matched the selectors")
	}
	ids := sortedExecIDs(selected)
	peers := make([]execPeer, 0, len(ids))
	for _, id := range ids {
		if err := validateExecPeerID(id); err != nil {
			return nil, err
		}
		if err := checkExecPolicyTarget(cmd, cfg, id); err != nil {
			return nil, err
		}
		insecure := peerAllowsInsecure(cfg, id)
		if insecure {
			if err := enforcePolicyOperation(cmd, "insecure"); err != nil {
				return nil, &execPolicyTargetError{peerID: id, err: err}
			}
		}
		peers = append(peers, execPeer{ID: id, Password: passwords[id], AllowInsecure: insecure})
	}
	return peers, nil
}

func validateExecTrustedTargets(peers []execPeer) (string, error) {
	for _, peer := range peers {
		if (hbb.DialOpts{PeerID: peer.ID}).IsDirect() {
			return peer.ID, errTrustedDeviceDirectUnsupported
		}
	}
	return "", nil
}

func checkExecPolicyTarget(cmd *cobra.Command, cfg *config.Config, id string) error {
	if err := enforcePolicyTarget(cmd, cfg, id, getServerFlag(cmd)); err != nil {
		return &execPolicyTargetError{peerID: id, err: err}
	}
	return nil
}

func matchesAnyExecTag(tags, wanted []string) bool {
	for _, want := range wanted {
		if hasTagString(tags, want) {
			return true
		}
	}
	return false
}

func sortedExecIDs(set map[string]bool) []string {
	ids := make([]string, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func validateExecPeerID(id string) error {
	if id == "" {
		return usageErrorf("peer ID must not be empty")
	}
	if len(id) > maxExecPeerIDLength {
		return usageErrorf("peer ID is too long (%d bytes; maximum %d)", len(id), maxExecPeerIDLength)
	}
	for _, r := range id {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return usageErrorf("peer ID %q must not contain whitespace or control characters", id)
		}
	}
	return nil
}

func runExecHost(parent context.Context, base execDialBase, host execPeer, password, command string, commandTimeout time.Duration) execHostResult {
	start := time.Now()
	opened := false
	hostCtx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	connectTimeout := base.Timeout
	if connectTimeout <= 0 {
		connectTimeout = 10 * time.Second
	}
	timer := time.AfterFunc(connectTimeout, func() {
		cancel(errExecConnectTimeout)
	})
	defer timer.Stop()

	var output boundedOutputWriter
	output.limit = maxExecOutputBytes
	var opts hbb.DialOpts
	if base.cmd != nil {
		var err error
		opts, err = dialOptsFromConfig(base.cmd, host.ID, password, pb.ConnType_TERMINAL, base.TrustDevice, base.OTP)
		if err != nil {
			timer.Stop()
			return commandResult(host.ID, start, &output, false, err)
		}
		opts.Yes = opts.Yes || host.AllowInsecure
		opts.Context = hostCtx
		if opts.Timeout <= 0 {
			opts.Timeout = base.Timeout
		}
	} else {
		opts = hbb.DialOpts{
			Server:     base.Server,
			PeerID:     host.ID,
			Password:   password,
			OTP:        base.OTP,
			Key:        base.Key,
			Token:      base.Token,
			ForceRelay: base.ForceRelay,
			Yes:        base.Yes || host.AllowInsecure,
			ConnType:   pb.ConnType_TERMINAL,
			Timeout:    base.Timeout,
			Context:    hostCtx,
		}
	}
	err := runShOneShotWithOptions(hostCtx, opts, command, shCommandOptions{}, commandTimeout, &output, func() {
		opened = true
		timer.Stop()
	})
	if err != nil && !opened && errors.Is(context.Cause(hostCtx), errExecConnectTimeout) {
		err = fmt.Errorf("connect timed out after %s: %w", connectTimeout, context.DeadlineExceeded)
	}
	return commandResult(host.ID, start, &output, opened, err)
}

var errUnsupportedShell = errors.New("unsupported peer or interpreter")

func commandResult(id string, start time.Time, output *boundedOutputWriter, opened bool, err error) execHostResult {
	result := execHostResult{ID: id, Success: err == nil, Output: output.String(), DurationMs: time.Since(start).Milliseconds(), Merged: true, Truncated: output.truncated, Completion: "not_started"}
	if opened {
		result.Completion = "unknown"
	}
	var exitStatus *CommandExitError
	var usage *UsageError
	var timeout interface{ Timeout() bool }
	switch {
	case err == nil:
		result.Completion = "confirmed"
		result.ExitCode = intPtr(0)
	case errors.As(err, &exitStatus):
		result.Completion = "confirmed"
		result.ExitCode = intPtr(exitStatus.Code)
		result.FailureKind = "remote_exit"
	case output.truncated:
		result.FailureKind = "output_limit"
	case errors.Is(err, errUnsupportedShell) || errors.Is(err, hbb.ErrNoTerminal):
		result.Completion = "not_started"
		result.FailureKind = "unsupported"
	case isPolicyError(err):
		result.FailureKind = "policy_denied"
	case errors.As(err, &usage):
		result.FailureKind = "usage"
		result.Completion = "not_started"
	case errors.Is(err, context.Canceled):
		result.FailureKind = "cancelled"
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout():
		result.FailureKind = "timeout"
	default:
		result.FailureKind = "transport"
	}
	if err != nil {
		result.Error = err.Error()
	}
	return result
}

func writeExecHuman(cmd *cobra.Command, results []execHostResult) error {
	out := cmd.OutOrStdout()
	errOut := cmd.ErrOrStderr()
	for _, result := range results {
		if _, err := fmt.Fprintf(out, "==> %s <==\n", hbb.PrintableText(result.ID)); err != nil {
			return err
		}
		if result.Output != "" {
			if _, err := io.WriteString(out, result.Output); err != nil {
				return err
			}
			if !strings.HasSuffix(result.Output, "\n") {
				if _, err := io.WriteString(out, "\n"); err != nil {
					return err
				}
			}
		}
		if !result.Success {
			message := result.Error
			if message == "" {
				if result.ExitCode != nil {
					message = fmt.Sprintf("remote command exited with status %d", *result.ExitCode)
				} else {
					message = "remote command failed"
				}
			}
			if _, err := fmt.Fprintf(errOut, "%s: %s\n", hbb.PrintableText(result.ID), hbb.PrintableText(message)); err != nil {
				return err
			}
		}
	}
	return nil
}
