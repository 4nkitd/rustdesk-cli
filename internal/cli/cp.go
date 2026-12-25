package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/4nkitd/rustdesk-cli/internal/hbb"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

const cpProgressInterval = 100 * time.Millisecond

type cpSummaryJSON struct {
	Destinations []hbb.TransferResult `json:"destinations"`
	Version      int                  `json:"version"`
	Success      bool                 `json:"success"`
	Direction    string               `json:"direction"`
	Files        int                  `json:"files"`
	Bytes        int64                `json:"bytes"`
	DurationMs   int64                `json:"duration_ms"`
}

func newCpCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cp [<ref>] <src> <dst>",
		Short: "copy files between local and remote peer",
		RunE:  runCp,
	}
	cmd.Flags().BoolP("recursive", "r", false, "copy directories recursively")
	cmd.Flags().StringP("direction", "d", "", "transfer direction: up (local->remote) or down (remote->local)")
	cmd.Flags().Bool("resume", false, "unsupported: remote-prefix freshness cannot be verified")
	cmd.Flags().Bool("overwrite", false, "allow replacing destination files; required for uploads")
	cmd.Flags().Bool("skip", false, "skip existing destination files")
	cmd.Flags().Bool("include-hidden", false, "include hidden files and directories")
	cmd.Flags().Bool("quiet", false, "suppress progress and completion messages on stderr")
	cmd.Flags().Bool("verify", false, "compare SHA-256 with a second remote read (requires download permission)")
	cmd.MarkFlagsMutuallyExclusive("overwrite", "skip")
	return cmd
}

func runCp(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	var peerID string
	defer func() {
		err = finishAudit(cmd, started, AuditEvent{Action: "cp", PeerID: peerID, Server: getServerFlag(cmd)}, err)
	}()
	defer func() { err = emitJSONError(cmd, err) }()

	peerID, password, remArgs, err := resolveTarget(cmd, args)
	if err != nil {
		return err
	}
	if err := enforcePolicyOperation(cmd, "copy"); err != nil {
		return err
	}
	if len(remArgs) != 2 {
		return usageErrorf("usage: rdcli cp [<ref>] <src> <dst>")
	}
	src, dst := remArgs[0], remArgs[1]
	if src == "" || dst == "" {
		return usageErrorf("source and destination paths must not be empty")
	}
	recursive, _ := cmd.Flags().GetBool("recursive")
	direction, _ := cmd.Flags().GetString("direction")
	resume, _ := cmd.Flags().GetBool("resume")
	skip, _ := cmd.Flags().GetBool("skip")
	overwrite, _ := cmd.Flags().GetBool("overwrite")
	includeHidden, _ := cmd.Flags().GetBool("include-hidden")
	quiet, _ := cmd.Flags().GetBool("quiet")
	if skip && overwrite {
		return usageErrorf("--skip and --overwrite are mutually exclusive")
	}
	if skip && flagBoolTrue(cmd, "verify") {
		return usageErrorf("--verify cannot confirm skipped files")
	}

	up := true
	switch strings.ToLower(direction) {
	case "":
		return usageErrorf("specify --direction up or down; local and remote paths are ambiguous")
	case "up", "to-remote":
		up = true
	case "down", "to-local":
		up = false
	default:
		return usageErrorf("invalid direction %q (want up or down)", direction)
	}
	if resume {
		return usageErrorf("--resume is unavailable: remote-prefix freshness cannot be verified; retry a fresh transfer")
	}
	if up && !overwrite {
		return usageErrorf("uploads require --overwrite; the peer protocol cannot guarantee atomic no-clobber or skip")
	}
	directionName := "up"
	if !up {
		directionName = "down"
	}

	if err := beginAudit(cmd, AuditEvent{Action: "cp", PeerID: peerID, Server: getServerFlag(cmd)}); err != nil {
		return err
	}
	ctx, stop := signalContext(cmd.Context())
	defer stop()
	opts, err := dialOptsChecked(cmd, peerID, password, pb.ConnType_FILE_TRANSFER)
	if err != nil {
		return err
	}
	opts.Context = ctx
	remoteDir := dst
	if !up {
		remoteDir = src
	}
	ft, err := hbb.NewFileTransfer(opts, remoteDir)
	if err != nil {
		return fmt.Errorf("cp: %w", err)
	}
	defer ft.Close()
	policy := hbb.TransferPolicy{Existing: "error", Resume: resume, IncludeHidden: includeHidden, Verify: flagBoolTrue(cmd, "verify")}
	if overwrite {
		policy.Existing = "overwrite"
	}
	if skip {
		policy.Existing = "skip"
	}
	if err := ft.SetPolicy(policy); err != nil {
		return err
	}

	errOut := cmd.ErrOrStderr()
	showProgress := !quiet && stderrIsTerminal(cmd)
	var lastProgress time.Time
	printedProgress := false
	var filesDone int
	var doneBytes int64

	progress := func(filesNow, filesTotal int, bytesNow, totalBytes int64) {
		filesDone = filesNow
		doneBytes = bytesNow
		if !showProgress {
			return
		}
		final := filesTotal > 0 && filesNow >= filesTotal
		now := time.Now()
		if !final && !lastProgress.IsZero() && now.Sub(lastProgress) < cpProgressInterval {
			return
		}
		pct := 0
		if totalBytes > 0 {
			pct = int(float64(bytesNow) / float64(totalBytes) * 100)
		} else if final {
			pct = 100
		}
		// Clamp here so the bar and the printed number always agree.
		if pct < 0 {
			pct = 0
		} else if pct > 100 {
			pct = 100
		}
		fmt.Fprintf(errOut, "\r%s %d/%d files %d%%", progressSpinner(pct), filesNow, filesTotal, pct)
		lastProgress = now
		printedProgress = true
	}

	start := time.Now()
	if up {
		err = ft.Send(src, dst, recursive, progress)
	} else {
		if recursive && !strings.HasSuffix(dst, string(os.PathSeparator)) {
			dst += string(os.PathSeparator)
		}
		err = ft.Receive(src, dst, progress)
	}
	if err != nil {
		return fmt.Errorf("cp: %w", err)
	}
	elapsed := time.Since(start)
	if !quiet {
		prefix := ""
		if printedProgress {
			prefix = "\r"
		}
		fmt.Fprintf(errOut, "%scopied in %s\n", prefix, elapsed.Round(time.Millisecond))
	}
	if isJSONFlag(cmd) {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(cpSummaryJSON{
			Destinations: ft.Results,
			Version:      1,
			Success:      true,
			Direction:    directionName,
			Files:        filesDone,
			Bytes:        doneBytes,
			DurationMs:   elapsed.Milliseconds(),
		})
	}
	return nil
}

func stderrIsTerminal(cmd *cobra.Command) bool {
	file, ok := cmd.ErrOrStderr().(*os.File)
	return ok && term.IsTerminal(int(file.Fd()))
}

func progressSpinner(pct int) string {
	const barLen = 20
	if pct < 0 {
		pct = 0
	} else if pct > 100 {
		pct = 100
	}
	filled := pct * barLen / 100
	return "[" + strings.Repeat("=", filled) + strings.Repeat(" ", barLen-filled) + "]"
}
