package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/4nkitd/rustdesk-cli/internal/config"
	"github.com/4nkitd/rustdesk-cli/internal/hbb"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

const statusHelp = `Print a read-only health snapshot for this machine and, with a peer ref, one peer.

Local checks always include the CLI version, config path, config file state
(presence, regular-file type, and parse result), desktop GUI login token
presence, and configured peer count. With a peer ref it adds the canonical
peer ID, configured name, saved-password presence, saved trusted-device
credential presence, allow_insecure setting, local tags, and target kind
(direct IP or RustDesk ID).

For a peer it also checks reachability with the global --timeout: direct-IP
targets get a plain TCP connect to host:port (default port 21118), and RustDesk
IDs get a rendezvous online query. When reachable and allowed by the resolved
dial consent, it runs the same read-only connection probe as info and doctor.
An insecure direct peer without --yes or allow_insecure = true is not probed;
the snapshot reports probe skipped with a hint. Policy violations fail before
network access.

It does not test file, clipboard, screenshot, terminal, or tunnel permissions,
does not modify local or remote state unless --trust-device is explicitly
passed (which requires config_write policy permission), and never prints
secrets. The probe
makes no screenshot request, but its default session may briefly activate
desktop capture on the peer. Reachability, transport, and peer details are
point-in-time observations, not guarantees.

Exit codes: 0 when the config state is ok or missing and no peer was given,
or when the peer is reachable and the probe succeeds or is skipped only for
missing direct-IP consent; 1 when the config is unreadable, unusable, or fails
to parse, or when the peer is offline, unreachable, or the probe fails; 2 for
usage errors.`

type statusConfigJSON struct {
	Path    string `json:"path"`
	State   string `json:"state"`
	Present bool   `json:"present"`
	Regular bool   `json:"regular"`
	Parse   string `json:"parse"`
}

type statusJSON struct {
	Version            int              `json:"version"`
	OK                 bool             `json:"ok"`
	CLIVersion         string           `json:"cli_version"`
	ConfigPath         string           `json:"config_path"`
	Config             statusConfigJSON `json:"config"`
	GUILogin           bool             `json:"gui_login"`
	PeerCount          *int             `json:"peer_count"`
	PeerID             string           `json:"peer_id,omitempty"`
	PeerName           string           `json:"peer_name,omitempty"`
	PasswordSaved      *bool            `json:"password_saved,omitempty"`
	TrustedDeviceSaved *bool            `json:"trusted_device_saved,omitempty"`
	AllowInsecure      *bool            `json:"allow_insecure,omitempty"`
	Tags               []string         `json:"tags,omitempty"`
	TargetKind         string           `json:"target_kind,omitempty"`
	Reachable          string           `json:"reachable,omitempty"`
	ReachLatencyMS     *int64           `json:"reach_latency_ms,omitempty"`
	ReachabilityErr    string           `json:"reachability_error,omitempty"`
	Probe              string           `json:"probe,omitempty"`
	ProbeReason        string           `json:"probe_reason,omitempty"`
	ProbeStage         string           `json:"probe_stage,omitempty"`
	ProbeTransport     string           `json:"probe_transport,omitempty"`
	ProbeSecured       *bool            `json:"probe_secured,omitempty"`
	ProbeElapsedMS     *int64           `json:"probe_elapsed_ms,omitempty"`
	ProbePlatform      *string          `json:"probe_platform,omitempty"`
	ProbeHostname      *string          `json:"probe_hostname,omitempty"`
	ProbeVersion       *string          `json:"probe_version,omitempty"`
	ProbeErrorCode     string           `json:"probe_error_code,omitempty"`
	ProbeError         string           `json:"probe_error,omitempty"`
	Hints              []string         `json:"hints"`
}

func newStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status [<ref>]",
		Short: "read-only local and peer health snapshot",
		Long:  statusHelp,
		Args:  maxNArgs(1, "usage: rdcli status [<id|name|tag>]"),
		RunE:  runStatus,
	}
}

func runStatus(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	var peerID string
	var auditOutcome string
	defer func() {
		event := AuditEvent{Action: "status", PeerID: peerID, Server: getServerFlag(cmd)}
		if auditOutcome != "" {
			event.Outcome = auditOutcome
		}
		err = finishAudit(cmd, started, event, err)
	}()
	defer func() { err = emitJSONError(cmd, err) }()

	report, cfg := collectLocalStatus()
	connectRef, _ := cmd.Flags().GetString("connect")
	if connectRef == "" && len(args) == 0 {
		if isTrustDeviceFlag(cmd) {
			return usageErrorf("--trust-device requires a peer target; local-only status cannot enroll a trusted device")
		}
		if err := beginAudit(cmd, AuditEvent{Action: "status", Server: getServerFlag(cmd)}); err != nil {
			return err
		}
		report.OK = statusLocalHealthy(&report)
		report.Hints = buildStatusHints(&report)
		return writeStatus(cmd, report)
	}

	id, password, remaining, err := resolveTarget(cmd, args)
	peerID = id
	if err != nil {
		if isPolicyError(err) {
			auditOutcome = "denied"
		}
		return err
	}
	if len(remaining) > 0 {
		return usageErrorf("unexpected arguments: %v", remaining)
	}
	server := getServerFlag(cmd)
	opts, err := dialOptsChecked(cmd, id, password, pb.ConnType_DEFAULT_CONN)
	if err != nil {
		if isPolicyError(err) {
			auditOutcome = "denied"
		}
		return err
	}
	if err := beginAudit(cmd, AuditEvent{Action: "status", PeerID: id, Server: server}); err != nil {
		return err
	}

	direct := hbb.DialOpts{PeerID: id}.IsDirect()
	if cfg == nil {
		cfg, _ = config.Load()
	}
	fillStatusPeer(&report, cfg, id, direct)

	timeout := getTimeoutFlag(cmd)
	reachStart := time.Now()
	reachable := "unknown"
	reachErr := ""
	if direct {
		addr := id
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(addr, "21118")
		}
		ctx := cmd.Context()
		if ctx == nil {
			ctx = context.Background()
		}
		conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = conn.Close()
			reachable = "online"
		} else {
			reachable = "offline"
			reachErr = err.Error()
		}
	} else {
		online, err := hbb.CheckOnline(server, id, timeout)
		switch {
		case err != nil:
			reachable = "unknown"
			reachErr = err.Error()
		case online:
			reachable = "online"
		default:
			reachable = "offline"
		}
	}
	reachMS := time.Since(reachStart).Milliseconds()
	report.Reachable = reachable
	report.ReachLatencyMS = &reachMS
	if reachErr != "" {
		report.ReachabilityErr = statusValue(reachErr)
	}

	if reachable != "online" {
		report.Probe = "skipped"
		if reachable == "offline" {
			report.ProbeReason = "offline"
		} else {
			report.ProbeReason = "reachability_unknown"
		}
	} else if direct && !opts.Yes {
		report.Probe = "skipped"
		report.ProbeReason = "insecure_consent_required"
	} else {
		diag := hbb.Probe(opts)
		fillStatusProbe(&report, diag)
	}
	refreshStatusTrustedDevice(&report, id)

	report.OK = statusLocalHealthy(&report) && report.Reachable == "online" &&
		(report.Probe == "ok" || (report.Probe == "skipped" && report.ProbeReason == "insecure_consent_required"))
	report.Hints = buildStatusHints(&report)
	return writeStatus(cmd, report)
}

// statusLocalHealthy treats an absent config as a usable local state: fresh
// installs have no config yet. Any other non-ok state blocks rdcli commands.
func statusLocalHealthy(report *statusJSON) bool {
	return report.Config.State == "ok" || report.Config.State == "missing"
}

func collectLocalStatus() (statusJSON, *config.Config) {
	report := statusJSON{
		Version:    1,
		CLIVersion: version,
		ConfigPath: config.Path(),
		GUILogin:   config.GUIAccessToken() != "",
	}
	check, _ := inspectConfig()
	cfgState := statusConfigJSON{Path: check.Path}
	var cfg *config.Config
	switch {
	case !check.Exists && check.Type == "missing":
		cfgState.State = "missing"
		cfgState.Parse = "missing"
		count := 0
		report.PeerCount = &count
		cfg = &config.Config{Peers: map[string]config.Peer{}, Tags: map[string][]string{}}
	case check.Status == "ok":
		cfgState.Present = true
		cfgState.Regular = true
		loaded, err := config.Load()
		if err != nil {
			cfgState.State = "parse error"
			cfgState.Parse = "failed"
		} else {
			cfgState.State = "ok"
			cfgState.Parse = "ok"
			count := len(loaded.Peers)
			report.PeerCount = &count
			cfg = loaded
		}
	default:
		cfgState.Present = check.Exists
		cfgState.Regular = check.Type == "regular"
		cfgState.State = check.Status
		cfgState.Parse = "skipped"
	}
	report.Config = cfgState
	return report, cfg
}

func fillStatusPeer(report *statusJSON, cfg *config.Config, id string, direct bool) {
	report.PeerID = statusValue(id)
	var peer config.Peer
	var tags []string
	if cfg != nil {
		peer = cfg.Peers[id]
		tags = cfg.TagsFor(id)
	}
	report.PeerName = statusValue(peer.Name)
	saved := peer.Password != ""
	report.PasswordSaved = &saved
	trustedSaved := peer.TrustedDeviceToken != ""
	report.TrustedDeviceSaved = &trustedSaved
	allow := peer.AllowInsecure
	report.AllowInsecure = &allow
	sort.Strings(tags)
	if len(tags) > 0 {
		report.Tags = make([]string, 0, len(tags))
		for _, tag := range tags {
			report.Tags = append(report.Tags, statusValue(tag))
		}
	}
	report.TargetKind = "rustdesk-id"
	if direct {
		report.TargetKind = "direct-ip"
	}
}

func refreshStatusTrustedDevice(report *statusJSON, id string) {
	if cfg, err := config.Load(); err == nil {
		saved := cfg.Peers[id].TrustedDeviceToken != ""
		report.TrustedDeviceSaved = &saved
	}
}

func fillStatusProbe(report *statusJSON, diag hbb.Diagnostics) {
	report.Probe = "failed"
	if diag.OK {
		report.Probe = "ok"
	}
	report.ProbeStage = statusValue(diag.Stage)
	report.ProbeTransport = statusValue(diag.Transport)
	if diag.Secured != nil {
		v := *diag.Secured
		report.ProbeSecured = &v
	}
	elapsed := diag.ElapsedMS
	report.ProbeElapsedMS = &elapsed
	if diag.Peer != nil {
		report.ProbePlatform = copyStatusString(diag.Peer.Platform)
		report.ProbeHostname = copyStatusString(diag.Peer.Hostname)
		report.ProbeVersion = copyStatusString(diag.Peer.Version)
	}
	if diag.Error != nil {
		report.ProbeErrorCode = statusValue(diag.Error.Code)
		report.ProbeError = statusValue(diag.Error.Message)
	}
}

func copyStatusString(value *string) *string {
	if value == nil {
		return nil
	}
	v := statusValue(*value)
	return &v
}

func statusValue(value string) string {
	value = strings.ToValidUTF8(value, "\uFFFD")
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, value)
	if runes := []rune(value); len(runes) > 256 {
		value = string(runes[:256])
	}
	return value
}

func writeStatus(cmd *cobra.Command, report statusJSON) error {
	out := cmd.OutOrStdout()
	if isJSONFlag(cmd) {
		if err := json.NewEncoder(out).Encode(report); err != nil {
			return fmt.Errorf("status: %w", err)
		}
	} else {
		var b strings.Builder
		writeStatusLine := func(key, value string) {
			fmt.Fprintf(&b, "%s: %s\n", key, value)
		}
		writeStatusLine("version", version)
		writeStatusLine("config_path", statusValue(report.ConfigPath))
		writeStatusLine("config", statusValue(report.Config.State))
		writeStatusLine("config_present", strconv.FormatBool(report.Config.Present))
		writeStatusLine("config_regular", strconv.FormatBool(report.Config.Regular))
		writeStatusLine("config_parse", report.Config.Parse)
		writeStatusLine("gui_login", statusFound(report.GUILogin))
		if report.PeerCount == nil {
			writeStatusLine("peer_count", "unknown")
		} else {
			writeStatusLine("peer_count", strconv.Itoa(*report.PeerCount))
		}
		if report.TargetKind != "" {
			name := report.PeerName
			if name == "" {
				name = "none"
			}
			tags := "none"
			if len(report.Tags) > 0 {
				tags = strings.Join(report.Tags, ", ")
			}
			writeStatusLine("peer_id", report.PeerID)
			writeStatusLine("peer_name", name)
			writeStatusLine("password_saved", statusYesNo(report.PasswordSaved != nil && *report.PasswordSaved))
			writeStatusLine("trusted_device_saved", statusYesNo(report.TrustedDeviceSaved != nil && *report.TrustedDeviceSaved))
			writeStatusLine("allow_insecure", strconv.FormatBool(report.AllowInsecure != nil && *report.AllowInsecure))
			writeStatusLine("tags", tags)
			writeStatusLine("target_kind", report.TargetKind)
			writeStatusLine("reachable", report.Reachable)
			if report.ReachLatencyMS != nil {
				writeStatusLine("reach_latency_ms", strconv.FormatInt(*report.ReachLatencyMS, 10))
			}
			if report.ReachabilityErr != "" {
				writeStatusLine("reachability_error", report.ReachabilityErr)
			}
			writeStatusLine("probe", report.Probe)
			if report.ProbeReason != "" {
				writeStatusLine("probe_reason", report.ProbeReason)
			}
			if report.Probe == "ok" || report.Probe == "failed" {
				writeStatusLine("probe_stage", report.ProbeStage)
				writeStatusLine("probe_transport", report.ProbeTransport)
				writeStatusLine("probe_secured", diagnosticBool(report.ProbeSecured))
				if report.ProbeElapsedMS != nil {
					writeStatusLine("probe_elapsed_ms", strconv.FormatInt(*report.ProbeElapsedMS, 10))
				}
				writeStatusLine("probe_platform", diagnosticString(report.ProbePlatform))
				writeStatusLine("probe_hostname", diagnosticString(report.ProbeHostname))
				writeStatusLine("probe_version", diagnosticString(report.ProbeVersion))
				if report.ProbeErrorCode != "" {
					writeStatusLine("probe_error_code", report.ProbeErrorCode)
				}
				if report.ProbeError != "" {
					writeStatusLine("probe_error", report.ProbeError)
				}
			}
		}
		b.WriteString("Hints:\n")
		for _, hint := range report.Hints {
			fmt.Fprintf(&b, "- %s\n", hint)
		}
		if _, err := io.WriteString(out, b.String()); err != nil {
			return fmt.Errorf("status: %w", err)
		}
	}
	if !report.OK {
		return &SilentExitError{Code: 1}
	}
	return nil
}

func statusFound(found bool) string {
	if found {
		return "found"
	}
	return "not found"
}

func statusYesNo(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}

func buildStatusHints(report *statusJSON) []string {
	var hints []string
	add := func(hint string) {
		if len(hints) >= 4 {
			return
		}
		sanitized := statusValue(hint)
		for _, existing := range hints {
			if existing == sanitized {
				return
			}
		}
		hints = append(hints, sanitized)
	}

	configIssue := report.Config.State != "ok" && report.Config.State != "missing"
	if configIssue {
		add("rdcli config check")
		if report.Config.Parse == "failed" {
			add("fix the config file syntax, then rerun rdcli status")
		} else if strings.HasPrefix(report.Config.State, "permissions too open") {
			add(fmt.Sprintf("restrict config permissions: chmod 600 %s", report.ConfigPath))
		} else if report.Config.Present {
			add("replace or fix the config file, then rerun rdcli status")
		}
	}

	if report.TargetKind == "" {
		if !report.GUILogin {
			add("rdcli auth status")
		}
		add("rdcli devices")
		add("rdcli status <ref>")
	} else {
		id := report.PeerID
		switch report.Probe {
		case "skipped":
			switch report.ProbeReason {
			case "insecure_consent_required":
				add("direct-IP connections are unencrypted and unauthenticated; use --yes only over a trusted network")
				add(fmt.Sprintf("rdcli --yes -c %s status", id))
				add(fmt.Sprintf("or set allow_insecure = true under [peers.%q] in %s", id, report.ConfigPath))
			case "offline", "reachability_unknown":
				if report.TargetKind == "direct-ip" {
					add(fmt.Sprintf("verify the peer is running RustDesk at %s and the network path is open, then rerun rdcli status %s", id, id))
					add("rdcli config check")
				} else {
					add(fmt.Sprintf("rdcli ping %s", id))
					add(fmt.Sprintf("rdcli doctor %s", id))
					add("rdcli devices")
				}
			}
		case "failed":
			switch report.ProbeErrorCode {
			case "otp_required", "otp_failed", "otp_rejected":
				add(fmt.Sprintf("provide a fresh code with --otp <code> or RDC_OTP, then rerun rdcli status %s", id))
			case "trusted_device_unsupported":
				add("the peer needs RustDesk 1.5.1+ with permanent-password login, 2FA, and trusted devices enabled")
				add(fmt.Sprintf("rdcli auth trust %s", id))
			case "trusted_device_rejected":
				add(fmt.Sprintf("provide a fresh code with --otp <code> or RDC_OTP, then rerun rdcli status %s", id))
				add(fmt.Sprintf("re-enroll with rdcli auth trust %s or --trust-device", id))
				add(fmt.Sprintf("forget the saved credential with rdcli auth forget %s", id))
			case "rate_limited":
				add(fmt.Sprintf("wait before retrying rdcli status %s", id))
			case "trusted_device_invalid", "trusted_device_save_failed", "trusted_device_clear_failed":
				add(fmt.Sprintf("re-enroll with rdcli auth trust %s using a fresh --otp or RDC_OTP", id))
				add("rdcli config check")
				if report.TrustedDeviceSaved != nil && *report.TrustedDeviceSaved {
					add(fmt.Sprintf("forget the saved credential with rdcli auth forget %s", id))
				}
			case "login_rejected":
				add(fmt.Sprintf("update the saved password with rdcli connect %s", id))
				add(fmt.Sprintf("then rerun rdcli status %s", id))
			case "debug_enabled":
				add(fmt.Sprintf("unset RDC_DEBUG, then rerun rdcli status %s", id))
			default:
				add(fmt.Sprintf("rdcli doctor %s", id))
				add(fmt.Sprintf("rdcli info %s --json", id))
			}
		case "ok":
			add(fmt.Sprintf("rdcli info %s --json", id))
			add(fmt.Sprintf("rdcli doctor %s", id))
		}
	}
	if len(hints) == 0 {
		add("rdcli status")
	}
	return hints
}
