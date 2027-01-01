package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/4nkitd/rustdesk-cli/internal/config"
	"github.com/4nkitd/rustdesk-cli/internal/hbb"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"

	"github.com/spf13/cobra"
)

func newAuthCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "auth",
		Short: "manage login token",
	}

	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "show login status",
		RunE:  runAuthStatus,
	}
	importCmd := &cobra.Command{
		Use:   "import-gui",
		Short: "import login token from RustDesk desktop app",
		RunE:  runAuthImport,
	}
	logoutCmd := &cobra.Command{
		Use:   "logout",
		Short: "clear stored login token",
		RunE:  runAuthLogout,
	}
	setCmd := &cobra.Command{
		Use:   "set [token]",
		Short: "set login token explicitly",
		Args:  maxNArgs(1, "usage: rdcli auth set <token> | rdcli auth set --stdin"),
		RunE:  runAuthSet,
	}
	setCmd.Flags().Bool("stdin", false, "read token from standard input (a single trailing newline is removed)")
	trustCmd := &cobra.Command{
		Use:   "trust [<ref>]",
		Short: "enroll this device as a trusted device for a peer",
		Long:  authTrustHelp,
		Args:  maxNArgs(1, "usage: rdcli auth trust <id|name|tag>"),
		RunE:  runAuthTrust,
	}
	forgetCmd := &cobra.Command{
		Use:   "forget [<ref>]",
		Short: "forget a locally saved trusted-device credential",
		Long:  authForgetHelp,
		Args:  maxNArgs(1, "usage: rdcli auth forget <id|name|tag>"),
		RunE:  runAuthForget,
	}
	cmd.AddCommand(statusCmd, importCmd, logoutCmd, setCmd, trustCmd, forgetCmd)
	return cmd
}

const authTrustHelp = `Enroll this device as a trusted device for a peer.

Use the positional reference or the global -c/--connect <ref> flag (exactly one
target). Requires a peer running RustDesk 1.5.1+ with permanent-password primary
authentication, two-factor authentication (2FA), and trusted devices enabled.
Requires a fresh OTP (--otp or RDC_OTP) and an authenticated encrypted
connection with a verified peer identity; direct-IP connections are rejected.
Requests a new or replacement credential from the host and stores it encrypted
locally for the normalized server and verified peer identity. Requires policy
config_write permission and enforces target policy before dialing. The login
uses the default diagnostic session, which may briefly activate desktop capture
on the peer (same as doctor and bench).

--trust-device is redundant and rejected here. --json emits a version 1 object
with peer_id and trusted_device_saved; it never includes the token, encrypted
blob, or scope.`

const authForgetHelp = `Forget the locally saved trusted-device credential for a peer.

Use the positional reference or the global -c/--connect <ref> flag (exactly one
target). Clears only this machine's encrypted credential (and any stray scope
value) and does not contact the peer or revoke the peer-side trusted-device
grant, which remains until revoked on the peer or trusted-device settings
change. Requires policy config_write permission and enforces target policy.

--trust-device is not valid here. --json emits a version 1 object with peer_id
and trusted_device_saved (false).`

type authTrustedDeviceJSON struct {
	Version            int    `json:"version"`
	Action             string `json:"action"`
	PeerID             string `json:"peer_id"`
	TrustedDeviceSaved bool   `json:"trusted_device_saved"`
}

func writeAuthTrustedDeviceResult(cmd *cobra.Command, action, peerID string, saved bool, plain string) error {
	if isJSONFlag(cmd) {
		if err := json.NewEncoder(cmd.OutOrStdout()).Encode(authTrustedDeviceJSON{
			Version: 1, Action: action, PeerID: peerID, TrustedDeviceSaved: saved,
		}); err != nil {
			return fmt.Errorf("auth %s: %w", action, err)
		}
		return nil
	}
	if _, err := fmt.Fprint(cmd.OutOrStdout(), plain); err != nil {
		return fmt.Errorf("auth %s: %w", action, err)
	}
	return nil
}

func validateAuthPeerTargetArgs(cmd *cobra.Command, args []string, usage string) error {
	connectRef, _ := cmd.Flags().GetString("connect")
	if len(args) > 1 {
		return usageErrorf("%s", usage)
	}
	if connectRef != "" {
		if len(args) != 0 {
			return usageErrorf("%s", usage)
		}
		return nil
	}
	if len(args) != 1 {
		return usageErrorf("%s", usage)
	}
	return nil
}

type authStatusJSON struct {
	Version        int    `json:"version"`
	LoggedIn       bool   `json:"logged_in"`
	Source         string `json:"source,omitempty"`
	PasswordSet    bool   `json:"password_set"`
	TrustedDevices int    `json:"trusted_devices"`
}

func runAuthStatus(cmd *cobra.Command, args []string) error {
	if len(args) != 0 {
		return usageErrorf("usage: rdcli auth status")
	}
	if err := rejectTrustDeviceFlag(cmd); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return errors.New("auth: could not load config")
	}

	source := ""
	switch {
	case cfg.AccessToken != "":
		source = "config"
	case guiAccessToken(cmd) != "":
		source = "gui"
	}
	passwords := 0
	trustedDevices := 0
	for _, peer := range cfg.Peers {
		if peer.Password != "" {
			passwords++
		}
		if peer.TrustedDeviceToken != "" {
			trustedDevices++
		}
	}

	st := authStatusJSON{
		Version:        3,
		LoggedIn:       source != "",
		Source:         source,
		PasswordSet:    passwords > 0,
		TrustedDevices: trustedDevices,
	}

	out := cmd.OutOrStdout()
	if isJSONFlag(cmd) {
		return json.NewEncoder(out).Encode(st)
	}

	if st.LoggedIn {
		fmt.Fprintf(out, "logged in (%s)\n", source)
	} else {
		fmt.Fprintln(out, "not logged in")
		source = "-"
	}
	fmt.Fprintf(out, "source:   %s\n", source)
	if st.PasswordSet {
		fmt.Fprintf(out, "saved passwords: %d peer(s)\n", passwords)
	}
	if st.TrustedDevices > 0 {
		fmt.Fprintf(out, "trusted devices: %d peer(s)\n", trustedDevices)
	}
	return nil
}

func runAuthTrust(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	var peerID string
	defer func() {
		err = finishAudit(cmd, started, AuditEvent{Action: "auth_trust", PeerID: peerID, Server: getServerFlag(cmd)}, err)
	}()
	defer func() { err = emitJSONError(cmd, err) }()
	if err := validateAuthPeerTargetArgs(cmd, args, "usage: rdcli auth trust <id|name|tag>"); err != nil {
		return err
	}
	if isTrustDeviceFlag(cmd) {
		return usageErrorf("--trust-device is redundant with rdcli auth trust; it always requests trusted-device enrollment")
	}
	if err := enforcePolicyOperation(cmd, "config_write"); err != nil {
		return err
	}
	if _, err := config.Load(); err != nil {
		return errors.New("auth: could not load config")
	}
	id, password, remaining, err := resolveTarget(cmd, args)
	if err != nil {
		return err
	}
	peerID = id
	if len(remaining) != 0 {
		return usageErrorf("usage: rdcli auth trust <id|name|tag>")
	}
	opts, err := dialOptsFor(cmd, id, password, pb.ConnType_DEFAULT_CONN, true)
	if err != nil {
		return err
	}
	// Enroll now: do not reuse the saved credential, so the peer must issue an
	// OTP challenge and a replacement token.
	opts.TrustedDeviceToken = nil
	opts.TrustedDeviceScope = ""
	saveToken := opts.OnTrustedDeviceToken
	issued := false
	opts.OnTrustedDeviceToken = func(token []byte, scope string) error {
		if saveToken == nil {
			return errors.New("could not store trusted-device credential")
		}
		if err := saveToken(token, scope); err != nil {
			return err
		}
		issued = true
		return nil
	}
	opts.OnTrustedDeviceSkipped = func() {}
	if err := beginAudit(cmd, AuditEvent{Action: "auth_trust", PeerID: id, Server: getServerFlag(cmd)}); err != nil {
		return err
	}
	conn, err := hbb.Connect(opts)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.Login(hbb.LoginDefault, hbb.LoginSpec{Option: &pb.OptionMessage{
		DisableAudio: pb.OptionMessage_Yes, DisableClipboard: pb.OptionMessage_Yes,
		DisableKeyboard: pb.OptionMessage_Yes, DisableCamera: pb.OptionMessage_Yes,
		EnableFileTransfer: pb.OptionMessage_No, LockAfterSessionEnd: pb.OptionMessage_No,
	}}); err != nil {
		return err
	}
	if !issued {
		return errors.New("peer did not issue a trusted-device credential; ensure 2FA and trusted devices are enabled on the peer")
	}
	return writeAuthTrustedDeviceResult(cmd, "trust", id, true, fmt.Sprintf("trusted device saved for %s\n", id))
}

func runAuthForget(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	var peerID string
	defer func() {
		err = finishAudit(cmd, started, AuditEvent{Action: "auth_forget", PeerID: peerID, Server: getServerFlag(cmd)}, err)
	}()
	defer func() { err = emitJSONError(cmd, err) }()
	if err := validateAuthPeerTargetArgs(cmd, args, "usage: rdcli auth forget <id|name|tag>"); err != nil {
		return err
	}
	if err := rejectTrustDeviceFlag(cmd); err != nil {
		return err
	}
	if err := enforcePolicyOperation(cmd, "config_write"); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return errors.New("auth: could not load config")
	}
	id, _, remaining, err := resolveTarget(cmd, args)
	if err != nil {
		return err
	}
	peerID = id
	if len(remaining) != 0 {
		return usageErrorf("usage: rdcli auth forget <id|name|tag>")
	}
	if err := enforcePolicyTarget(cmd, cfg, id, getServerFlag(cmd)); err != nil {
		return err
	}
	if err := beginAudit(cmd, AuditEvent{Action: "auth_forget", PeerID: id, Server: getServerFlag(cmd)}); err != nil {
		return err
	}
	peer, ok := cfg.Peers[id]
	if !ok || (peer.TrustedDeviceToken == "" && peer.TrustedDeviceScope == "") {
		return writeAuthTrustedDeviceResult(cmd, "forget", id, false, fmt.Sprintf("no trusted device stored for %s\n", id))
	}
	if err := config.Update(func(fresh *config.Config) error {
		fresh.ClearTrustedDevice(id)
		return nil
	}); err != nil {
		return errors.New("auth: could not save config")
	}
	return writeAuthTrustedDeviceResult(cmd, "forget", id, false, fmt.Sprintf("forgot trusted device for %s (peer-side grant remains until revoked or trusted-device settings change)\n", id))
}

func runAuthImport(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	defer func() {
		err = finishAudit(cmd, started, AuditEvent{Action: "auth_import_gui"}, err)
	}()
	if len(args) != 0 {
		return usageErrorf("usage: rdcli auth import-gui")
	}
	if err := rejectTrustDeviceFlag(cmd); err != nil {
		return err
	}
	if err := enforcePolicyOperation(cmd, "config_write"); err != nil {
		return err
	}
	tok := guiAccessToken(cmd)
	if tok == "" {
		return errors.New("auth: no token found in RustDesk desktop app config")
	}
	if err := beginAudit(cmd, AuditEvent{Action: "auth_import_gui"}); err != nil {
		return err
	}
	if _, err := config.Load(); err != nil {
		return errors.New("auth: could not load config")
	}
	if err := config.Update(func(fresh *config.Config) error {
		fresh.SetAccessToken(tok)
		return nil
	}); err != nil {
		return errors.New("auth: could not save config")
	}
	fmt.Fprintln(cmd.OutOrStdout(), "imported token from RustDesk desktop app config")
	return nil
}

func runAuthLogout(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	defer func() {
		err = finishAudit(cmd, started, AuditEvent{Action: "auth_logout"}, err)
	}()
	if len(args) != 0 {
		return usageErrorf("usage: rdcli auth logout")
	}
	if err := rejectTrustDeviceFlag(cmd); err != nil {
		return err
	}
	if err := enforcePolicyOperation(cmd, "config_write"); err != nil {
		return err
	}
	if err := beginAudit(cmd, AuditEvent{Action: "auth_logout"}); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return errors.New("auth: could not load config")
	}
	if cfg.AccessToken == "" {
		fmt.Fprintln(cmd.OutOrStdout(), "no token stored")
		return nil
	}
	if err := config.Update(func(fresh *config.Config) error {
		fresh.SetAccessToken("")
		return nil
	}); err != nil {
		return errors.New("auth: could not save config")
	}
	fmt.Fprintln(cmd.OutOrStdout(), "logged out")
	return nil
}

func runAuthSet(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	defer func() {
		err = finishAudit(cmd, started, AuditEvent{Action: "auth_set"}, err)
	}()
	stdin, _ := cmd.Flags().GetBool("stdin")
	if stdin && len(args) > 0 {
		return usageErrorf("auth: provide the token either as an argument or with --stdin, not both")
	}
	if !stdin && len(args) == 0 {
		return usageErrorf("usage: rdcli auth set <token> | rdcli auth set --stdin")
	}
	if err := rejectTrustDeviceFlag(cmd); err != nil {
		return err
	}
	if err := enforcePolicyOperation(cmd, "config_write"); err != nil {
		return err
	}
	var token string
	if stdin {
		value, err := readPasswordSecret(cmd.InOrStdin(), "auth token from stdin")
		if err != nil {
			return err
		}
		token = strings.TrimSpace(value)
	} else {
		token = strings.TrimSpace(args[0])
	}
	if token == "" {
		return usageErrorf("auth: token must not be empty; use `rdcli auth logout` to clear a stored token")
	}
	registerAuditSecret(cmd, token)
	if err := beginAudit(cmd, AuditEvent{Action: "auth_set"}); err != nil {
		return err
	}
	if _, err := config.Load(); err != nil {
		return errors.New("auth: could not load config")
	}
	if err := config.Update(func(fresh *config.Config) error {
		fresh.SetAccessToken(token)
		return nil
	}); err != nil {
		return errors.New("auth: could not save config")
	}
	fmt.Fprintln(cmd.OutOrStdout(), "token saved")
	return nil
}
