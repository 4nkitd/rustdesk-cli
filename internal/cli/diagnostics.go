package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/4nkitd/rustdesk-cli/internal/hbb"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func newInfoCmd() *cobra.Command {
	return &cobra.Command{
		Use: "info [<ref>]", Short: "read peer information from a live authenticated connection",
		Long: diagnosticHelp,
		Args: maxNArgs(1, "usage: rdcli info [<id|name|tag>]"), RunE: runDiagnostics,
	}
}

func newDoctorCmd() *cobra.Command {
	return &cobra.Command{
		Use: "doctor [<ref>]", Short: "probe one peer connection and authentication without remote changes",
		Long: diagnosticHelp,
		Args: maxNArgs(1, "usage: rdcli doctor [<id|name|tag>]"), RunE: runDiagnostics,
	}
}

const diagnosticHelp = `Connect to one peer, authenticate in a read-only session, and close it.
The timeout applies to each connection phase and separately to authentication.
Capabilities report advertised or not_advertised from the probed connection's
PeerInfo features (unknown when PeerInfo or features are absent). Diagnostics
uses a default connection, so port_forward_mux is normally not_advertised or
unknown here and is meaningful only for port-forward connections.
Permissions are announcements observed during this short probe; missing
announcements remain unknown. Success does not establish permission to run
terminals, tunnels, or file operations.
Supply --otp or RDC_OTP when the peer requires two-factor authentication.
Diagnostics makes no screenshot request and retains no screen content, but
the default session may briefly start desktop capture on the peer.`

func runDiagnostics(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	var peerID string
	var auditOutcome string
	defer func() {
		event := AuditEvent{Action: cmd.Name(), PeerID: peerID, Server: getServerFlag(cmd)}
		if auditOutcome != "" {
			event.Outcome = auditOutcome
		}
		err = finishAudit(cmd, started, event, err)
	}()
	peerID, password, remaining, err := resolveTarget(cmd, args)
	if err != nil || len(remaining) != 0 {
		policyDenied := err != nil && isPolicyError(err)
		var de *hbb.DiagnosticError
		if policyDenied {
			auditOutcome = "denied"
			de = &hbb.DiagnosticError{Stage: "resolve", Code: "policy_denied", Message: err.Error()}
		} else {
			de = &hbb.DiagnosticError{Stage: "resolve", Code: "invalid_target", Message: "could not resolve one peer target"}
		}
		failure := writeDiagnostics(cmd, hbb.Diagnostics{Version: 1, Stage: de.Stage, Transport: "unknown", Error: de})
		// The diagnostic stays the same; only a config that cannot load is a
		// runtime failure. Everything else is a usage error and exits 2.
		var usage *UsageError
		if len(remaining) != 0 || (!policyDenied && errors.As(err, &usage)) {
			return &UsageError{msg: failure.Error(), err: failure}
		}
		return failure
	}
	server := getServerFlag(cmd)
	opts, err := dialOptsChecked(cmd, peerID, password, pb.ConnType_DEFAULT_CONN)
	if err != nil {
		if isPolicyError(err) {
			auditOutcome = "denied"
		}
		de := classifyDiagnosticDialError(err)
		return writeDiagnostics(cmd, hbb.Diagnostics{Version: 1, Stage: de.Stage, Transport: "unknown", Error: de})
	}
	if err := beginAudit(cmd, AuditEvent{Action: cmd.Name(), PeerID: peerID, Server: server}); err != nil {
		return err
	}
	result := hbb.Probe(opts)
	return writeDiagnostics(cmd, result)
}

func classifyDiagnosticDialError(err error) *hbb.DiagnosticError {
	de := &hbb.DiagnosticError{Stage: "resolve", Code: "invalid_target", Message: "could not resolve one peer target"}
	if isPolicyError(err) {
		de = &hbb.DiagnosticError{Stage: "resolve", Code: "policy_denied", Message: err.Error()}
	} else if hbb.IsTrustedDeviceError(err) {
		de = &hbb.DiagnosticError{Stage: "resolve", Code: "trusted_device_unsupported", Message: err.Error()}
	}
	return de
}

func writeDiagnostics(cmd *cobra.Command, result hbb.Diagnostics) error {
	var writeErr error
	if isJSONFlag(cmd) {
		writeErr = json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	} else {
		var out strings.Builder
		status := "failed"
		if result.OK {
			status = "ok"
		}
		fmt.Fprintf(&out, "%s (%s, %dms)\n", status, result.Stage, result.ElapsedMS)
		fmt.Fprintf(&out, "transport: %s\nsecured: %s\n", result.Transport, diagnosticBool(result.Secured))
		if pi := result.Peer; pi != nil {
			fmt.Fprintf(&out, "version: %s\nplatform: %s\nhostname: %s\n", diagnosticString(pi.Version), diagnosticString(pi.Platform), diagnosticString(pi.Hostname))
		}
		for _, name := range sortedDiagnosticKeys(result.Capabilities) {
			fmt.Fprintf(&out, "capability %s: %s\n", name, result.Capabilities[name])
		}
		for _, name := range sortedDiagnosticKeys(result.Permissions) {
			fmt.Fprintf(&out, "observed permission %s: %s\n", name, diagnosticBool(result.Permissions[name]))
		}
		if result.Error != nil {
			fmt.Fprintf(&out, "error: %s (%s)\n", result.Error.Message, result.Error.Code)
		}
		_, writeErr = io.WriteString(cmd.OutOrStdout(), out.String())
	}
	switch {
	case writeErr != nil && result.Error != nil:
		return fmt.Errorf("%w; %s report not written: %w", result.Error, cmd.Name(), writeErr)
	case writeErr != nil:
		return fmt.Errorf("%s: %w", cmd.Name(), writeErr)
	case result.Error != nil:
		return result.Error
	}
	return nil
}

func sortedDiagnosticKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func diagnosticBool(value *bool) string {
	if value == nil {
		return "unknown"
	}
	if *value {
		return "true"
	}
	return "false"
}

func diagnosticString(value *string) string {
	if value == nil {
		return "unknown"
	}
	return *value
}
