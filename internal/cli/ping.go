package cli

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/4nkitd/rustdesk-cli/internal/hbb"

	"github.com/spf13/cobra"
)

type pingJSON struct {
	Version   int    `json:"version"`
	ID        string `json:"id"`
	Online    bool   `json:"online"`
	LatencyMs int64  `json:"latency_ms"`
}

func newPingCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ping [<ref>]",
		Short: "check if peer is online",
		Args:  maxNArgs(1, "usage: rdcli ping <id>"),
		RunE:  runPing,
	}
}

func runPing(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	var peerID string
	defer func() {
		err = finishAudit(cmd, started, AuditEvent{Action: "ping", PeerID: peerID, Server: getServerFlag(cmd)}, err)
	}()
	defer func() { err = emitJSONError(cmd, err) }()
	if err := rejectTrustDeviceFlag(cmd); err != nil {
		return err
	}
	peerID, _, remArgs, err := resolveTarget(cmd, args)
	if err != nil {
		return err
	}
	if len(remArgs) > 0 {
		return usageErrorf("unexpected arguments: %v", remArgs)
	}

	server := getServerFlag(cmd)
	timeout := getTimeoutFlag(cmd)
	if err := beginAudit(cmd, AuditEvent{Action: "ping", PeerID: peerID, Server: server}); err != nil {
		return err
	}

	start := time.Now()
	online, err := hbb.CheckOnline(server, peerID, timeout)
	latency := time.Since(start)
	if err != nil {
		return fmt.Errorf("ping failed: %w", err)
	}

	if err := writePing(cmd, peerID, online, latency); err != nil {
		return err
	}
	if !online {
		return &SilentExitError{Code: 1}
	}
	return nil
}

func writePing(cmd *cobra.Command, peerID string, online bool, latency time.Duration) error {
	out := cmd.OutOrStdout()
	if isJSONFlag(cmd) {
		if err := json.NewEncoder(out).Encode(pingJSON{Version: 1, ID: peerID, Online: online, LatencyMs: latency.Milliseconds()}); err != nil {
			return fmt.Errorf("ping: %w", err)
		}
		return nil
	}
	state := "offline"
	if online {
		state = "online"
	}
	if _, err := fmt.Fprintf(out, "%s (%s)\n", state, latency.Round(time.Millisecond)); err != nil {
		return fmt.Errorf("ping: %w", err)
	}
	return nil
}
