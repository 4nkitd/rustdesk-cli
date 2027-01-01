package cli

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/4nkitd/rustdesk-cli/internal/config"
	"github.com/4nkitd/rustdesk-cli/internal/hbb"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func newConnectCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "connect <id|name|tag>",
		Short: "save machine password and remember it",
		Args:  exactArgs(1, "usage: rdcli connect <id|name|tag> [--password <pw> | --password-stdin | --password-file <path> | --clear]"),
		RunE:  runConnect,
	}
	cmd.Flags().Bool("clear", false, "explicitly clear the saved password (cannot be combined with a password source)")
	return cmd
}

func newDisconnectCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "disconnect <id|name|tag>",
		Short: "forget saved machine password",
		Args:  exactArgs(1, "usage: rdcli disconnect <id|name|tag>"),
		RunE:  runDisconnect,
	}
	return cmd
}

func runConnect(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	var peerID string
	defer func() {
		err = finishAudit(cmd, started, AuditEvent{Action: "connect", PeerID: peerID, Server: getServerFlag(cmd)}, err)
	}()
	if err := rejectTrustDeviceFlag(cmd); err != nil {
		return err
	}
	if err := enforcePolicyOperation(cmd, "config_write"); err != nil {
		return err
	}
	ref := args[0]
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	id, _, err := ResolveRef(cfg, ref)
	if err != nil {
		return err
	}
	peerID = id
	if err := enforcePolicyTarget(cmd, cfg, id, getServerFlag(cmd)); err != nil {
		return err
	}
	clear, _ := cmd.Flags().GetBool("clear")
	var password string
	if clear {
		if passwordExplicit(cmd) {
			return usageErrorf("connect: --clear cannot be combined with --password, --password-stdin, or --password-file")
		}
	} else {
		password, err = resolvePasswordFlag(cmd)
		if err != nil {
			return err
		}
		if password == "" {
			password, err = promptPassword(cmd)
			if err != nil {
				return err
			}
		}
	}
	if err := beginAudit(cmd, AuditEvent{Action: "connect", PeerID: id, Server: getServerFlag(cmd)}); err != nil {
		return err
	}
	if err := config.Update(func(fresh *config.Config) error {
		fresh.SetPeersPassword(id, password)
		return nil
	}); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(cmd.OutOrStdout(), "connected to %s\n", id); err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	return nil
}

func promptPassword(cmd *cobra.Command) (string, error) {
	in := cmd.InOrStdin()
	file, ok := in.(*os.File)
	if !ok || !term.IsTerminal(int(file.Fd())) {
		return "", usageErrorf("connect: no password provided; use --password, --password-stdin, --password-file, RDC_PASSWORD, or run in a terminal")
	}
	if _, err := fmt.Fprint(cmd.ErrOrStderr(), "Password: "); err != nil {
		return "", fmt.Errorf("connect: write prompt: %w", err)
	}
	data, err := term.ReadPassword(int(file.Fd()))
	_, _ = fmt.Fprintln(cmd.ErrOrStderr())
	if err != nil {
		return "", fmt.Errorf("connect: read password: %w", err)
	}
	password := string(data)
	if strings.TrimSpace(password) == "" {
		return "", usageErrorf("connect: password must not be empty or whitespace")
	}
	registerAuditSecret(cmd, password)
	return password, nil
}

func runDisconnect(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	var peerID string
	defer func() {
		err = finishAudit(cmd, started, AuditEvent{Action: "disconnect", PeerID: peerID, Server: getServerFlag(cmd)}, err)
	}()
	if err := rejectTrustDeviceFlag(cmd); err != nil {
		return err
	}
	if err := enforcePolicyOperation(cmd, "config_write"); err != nil {
		return err
	}
	ref := args[0]
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	id, _, err := ResolveRef(cfg, ref)
	if err != nil {
		return err
	}
	peerID = id
	if err := enforcePolicyTarget(cmd, cfg, id, getServerFlag(cmd)); err != nil {
		return err
	}
	if err := beginAudit(cmd, AuditEvent{Action: "disconnect", PeerID: id, Server: getServerFlag(cmd)}); err != nil {
		return err
	}
	if err := config.Update(func(fresh *config.Config) error {
		fresh.SetPeersPassword(id, "")
		return nil
	}); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(cmd.OutOrStdout(), "disconnected from %s\n", id); err != nil {
		return fmt.Errorf("disconnect: %w", err)
	}
	return nil
}

// peerAllowsInsecure reports the config consent for one peer. It covers direct
// IP peers only: honoring it for an ID would let a rendezvous server that omits
// the peer's identity downgrade the connection.
func peerAllowsInsecure(cfg *config.Config, peerID string) bool {
	return cfg.Peers[peerID].AllowInsecure && hbb.DialOpts{PeerID: peerID}.IsDirect()
}

func insecureConsent(cmd *cobra.Command, peerID string) (bool, error) {
	if !isYesFlag(cmd) {
		cfg, err := config.Load()
		if err != nil {
			return false, fmt.Errorf("config: %w", err)
		}
		if !peerAllowsInsecure(cfg, peerID) {
			return false, nil
		}
	}
	if err := enforcePolicyOperation(cmd, "insecure"); err != nil {
		return false, err
	}
	return true, nil
}

func registerTrustedDeviceAuditSecrets(cmd *cobra.Command, token []byte) {
	for _, form := range hbb.TrustedDeviceTokenSecretForms(token) {
		registerAuditSecret(cmd, form)
	}
}

func rejectTrustDeviceFlag(cmd *cobra.Command) error {
	if !isTrustDeviceFlag(cmd) {
		return nil
	}
	return usageErrorf("--trust-device requires a peer connection with authentication and is not supported by %s", cmd.CommandPath())
}

var errTrustedDeviceDirectUnsupported = hbb.NewTrustedDeviceError(
	"trusted_device_unsupported",
	"trusted-device enrollment requires an authenticated encrypted connection; --trust-device is not supported on direct-IP connections",
)

func dialOptsChecked(cmd *cobra.Command, peerID, password string, connType pb.ConnType) (hbb.DialOpts, error) {
	return dialOptsFor(cmd, peerID, password, connType, isTrustDeviceFlag(cmd))
}

var trustedDeviceNoteMu sync.Mutex

func writeTrustedDeviceNote(cmd *cobra.Command, format string, args ...any) {
	if cmd == nil {
		return
	}
	trustedDeviceNoteMu.Lock()
	defer trustedDeviceNoteMu.Unlock()
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), format, args...)
}

func checkDialPreconditions(cmd *cobra.Command, peerID string, trustDevice bool) error {
	if trustDevice {
		if err := enforcePolicyOperation(cmd, "config_write"); err != nil {
			return err
		}
		if (hbb.DialOpts{PeerID: peerID}).IsDirect() {
			return errTrustedDeviceDirectUnsupported
		}
	}
	_, err := insecureConsent(cmd, peerID)
	return err
}

// applyTrustedDeviceDialOpts attaches stored trusted-device state and per-dial
// callbacks resolved from cfg. Callers rebuild opts for every connection so a
// token enrolled by one login is visible to the next dial.
func applyTrustedDeviceDialOpts(cmd *cobra.Command, cfg *config.Config, peerID string, trustDevice bool, opts *hbb.DialOpts) {
	var storedBlob string
	var trustedToken []byte
	trustedScope := ""
	if stored, scope, ok := cfg.TrustedDevice(peerID); ok {
		storedBlob = stored
		registerAuditSecret(cmd, stored)
		registerAuditSecret(cmd, scope)
		if token, err := hbb.DecryptTrustedDeviceToken(stored); err == nil && len(token) == 32 {
			trustedToken = token
			trustedScope = scope
			registerTrustedDeviceAuditSecrets(cmd, token)
		} else {
			writeTrustedDeviceNote(cmd, "note: ignored unreadable saved trusted-device credential; re-enroll with --trust-device or rdcli auth trust\n")
		}
	}
	opts.TrustDevice = trustDevice
	opts.TrustedDeviceToken = trustedToken
	opts.TrustedDeviceScope = trustedScope
	opts.OnTrustedDeviceRejected = func(rejectedScope string) error {
		if !trustDevice {
			writeTrustedDeviceNote(cmd, "note: peer rejected the saved trusted-device credential; re-enroll with --trust-device or rdcli auth trust, or remove it with rdcli auth forget\n")
			return nil
		}
		if storedBlob == "" {
			return nil
		}
		if err := config.Update(func(fresh *config.Config) error {
			fresh.ClearTrustedDeviceIf(peerID, storedBlob, rejectedScope)
			return nil
		}); err != nil {
			return errors.New("could not clear stale trusted-device credential")
		}
		return nil
	}
	if !trustDevice {
		return
	}
	opts.OnTrustedDeviceToken = func(token []byte, scope string) error {
		registerTrustedDeviceAuditSecrets(cmd, token)
		registerAuditSecret(cmd, scope)
		encrypted, err := hbb.EncryptTrustedDeviceToken(token)
		if err != nil {
			return errors.New("could not store trusted-device credential")
		}
		registerAuditSecret(cmd, encrypted)
		if err := config.Update(func(fresh *config.Config) error {
			if current, _, ok := fresh.TrustedDevice(peerID); ok && current != storedBlob {
				return errors.New("trusted-device credential changed concurrently")
			}
			fresh.SetTrustedDevice(peerID, encrypted, scope)
			return nil
		}); err != nil {
			return errors.New("could not store trusted-device credential")
		}
		return nil
	}
	opts.OnTrustedDeviceSkipped = func() {
		writeTrustedDeviceNote(cmd, "note: peer did not require 2FA; no trusted-device credential was enrolled\n")
	}
}

// dialOptsFromConfig builds per-dial options from current config/flags. Password
// and OTP are resolved by the caller so interactive input is read once.
func dialOptsFromConfig(cmd *cobra.Command, peerID, password string, connType pb.ConnType, trustDevice bool, otp string) (hbb.DialOpts, error) {
	if err := checkDialPreconditions(cmd, peerID, trustDevice); err != nil {
		return hbb.DialOpts{}, err
	}
	insecure, err := insecureConsent(cmd, peerID)
	if err != nil {
		return hbb.DialOpts{}, err
	}
	cfg, err := config.Load()
	if err != nil {
		return hbb.DialOpts{}, fmt.Errorf("config: %w", err)
	}
	opts := hbb.DialOpts{
		Server:     getServerFlag(cmd),
		PeerID:     peerID,
		Password:   password,
		OTP:        otp,
		Key:        getKeyFlag(cmd),
		Token:      getTokenFlag(cmd),
		ForceRelay: isRelayFlag(cmd),
		Yes:        insecure,
		ConnType:   connType,
		Timeout:    getTimeoutFlag(cmd),
		Context:    cmd.Context(),
	}
	applyTrustedDeviceDialOpts(cmd, cfg, peerID, trustDevice, &opts)
	return opts, nil
}

func dialOptsFor(cmd *cobra.Command, peerID, password string, connType pb.ConnType, trustDevice bool) (hbb.DialOpts, error) {
	if password == "" {
		password = getPasswordFlag(cmd)
	}
	return dialOptsFromConfig(cmd, peerID, password, connType, trustDevice, getOTPFlag(cmd))
}

func dialOpts(cmd *cobra.Command, peerID, password string, connType pb.ConnType) hbb.DialOpts {
	opts, err := dialOptsChecked(cmd, peerID, password, connType)
	if err != nil {
		opts.Yes = false
	}
	return opts
}
