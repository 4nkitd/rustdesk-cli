package cli

import (
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/4nkitd/rustdesk-cli/internal/config"
	"github.com/4nkitd/rustdesk-cli/internal/hbb"

	"github.com/spf13/cobra"
)

const maxSecretBytes = 64 << 10

func registerCommonFlags(cmd *cobra.Command) {
	cmd.PersistentFlags().StringP("password", "p", "", "password for peer (env: RDC_PASSWORD; an explicitly empty --password disables the env fallback)")
	cmd.PersistentFlags().Bool("password-stdin", false, "read peer password from standard input (a single trailing newline is removed)")
	cmd.PersistentFlags().String("password-file", "", "read peer password from a regular file (a single trailing newline is removed)")
	cmd.PersistentFlags().String("otp", "", "one-time code for peer 2FA (env: RDC_OTP; never saved)")
	cmd.PersistentFlags().Bool("trust-device", false, "enroll this device for trusted-device login during a 2FA challenge (requires an encrypted, verified connection)")
	cmd.PersistentFlags().String("server", "", "rendezvous server override: host:port or ws(s):// URL (env: RDC_SERVER)")
	cmd.PersistentFlags().String("key", "", "licence key for self-hosted server (env: RDC_KEY)")
	cmd.PersistentFlags().String("token", "", "login token (env: RDC_TOKEN)")
	cmd.PersistentFlags().Bool("relay", false, "force relay connection")
	cmd.PersistentFlags().Bool("yes", false, "allow unsigned, unencrypted connections on a trusted network")
	cmd.PersistentFlags().Bool("json", false, "output in JSON format")
	cmd.PersistentFlags().Duration("timeout", 10*time.Second, "connection timeout; downloads also give a silent peer this long, at least 60s")
	cmd.PersistentFlags().String("policy", "", "enforce a JSON policy file (env: RDC_POLICY)")
	cmd.PersistentFlags().String("audit-log", "", "append JSONL audit events to a file (env: RDC_AUDIT_LOG)")
}

func resolveTarget(cmd *cobra.Command, args []string) (peerID, password string, remArgs []string, err error) {
	if isYesFlag(cmd) {
		if err := enforcePolicyOperation(cmd, "insecure"); err != nil {
			return "", "", nil, err
		}
	}
	connectFlag, _ := cmd.Flags().GetString("connect")
	if connectFlag != "" {
		cfg, err := config.Load()
		if err != nil {
			return "", "", nil, fmt.Errorf("config: %w", err)
		}
		id, pw, err := ResolveRef(cfg, connectFlag)
		if err != nil {
			return "", "", nil, err
		}
		if err := enforcePolicyTarget(cmd, cfg, id, getServerFlag(cmd)); err != nil {
			return id, "", nil, err
		}
		if fp, err := resolvePasswordFlag(cmd); err != nil {
			return "", "", nil, err
		} else if fp != "" || passwordExplicit(cmd) || os.Getenv("RDC_PASSWORD") != "" {
			pw = fp
		}
		return id, pw, args, nil
	}
	if len(args) == 0 {
		return "", "", nil, usageErrorf("no machine specified: rdcli <cmd> <id> [args]")
	}
	ref := args[0]
	cfg, err := config.Load()
	if err != nil {
		return "", "", nil, fmt.Errorf("config: %w", err)
	}
	id, pw, err := ResolveRef(cfg, ref)
	if err != nil {
		return "", "", nil, err
	}
	if err := enforcePolicyTarget(cmd, cfg, id, getServerFlag(cmd)); err != nil {
		return id, "", nil, err
	}
	if fp, err := resolvePasswordFlag(cmd); err != nil {
		return "", "", nil, err
	} else if fp != "" || passwordExplicit(cmd) || os.Getenv("RDC_PASSWORD") != "" {
		pw = fp
	}
	return id, pw, args[1:], nil
}

func getPasswordFlag(cmd *cobra.Command) string {
	pw, err := resolvePasswordFlag(cmd)
	if err != nil {
		return ""
	}
	return pw
}

// passwordExplicit reports whether the caller explicitly selected a password
// source with a flag, including an explicitly empty --password.
func passwordExplicit(cmd *cobra.Command) bool {
	if flagChanged(cmd, "password") {
		return true
	}
	if flagBoolTrue(cmd, "password-stdin") {
		return true
	}
	return flagChanged(cmd, "password-file")
}

func resolvePasswordFlag(cmd *cobra.Command) (string, error) {
	passwordChanged := flagChanged(cmd, "password")
	stdin := flagBoolTrue(cmd, "password-stdin")
	fileChanged := flagChanged(cmd, "password-file")
	sources := 0
	if passwordChanged {
		sources++
	}
	if stdin {
		sources++
	}
	if fileChanged {
		sources++
	}
	if sources > 1 {
		return "", usageErrorf("use only one of --password, --password-stdin, or --password-file")
	}
	if passwordChanged {
		val, _ := flagString(cmd, "password")
		if val == "" {
			return "", nil
		}
		if strings.TrimSpace(val) == "" {
			return "", usageErrorf("password must not be empty or whitespace")
		}
		registerAuditSecret(cmd, val)
		return val, nil
	}
	if stdin {
		value, err := readPasswordSecret(cmd.InOrStdin(), "--password-stdin")
		if err != nil {
			return "", err
		}
		registerAuditSecret(cmd, value)
		return value, nil
	}
	if fileChanged {
		path, _ := flagString(cmd, "password-file")
		if path == "" {
			return "", usageErrorf("--password-file requires a path")
		}
		file, err := openPasswordFile(path)
		if err != nil {
			return "", err
		}
		defer file.Close()
		value, err := readPasswordSecret(file, "--password-file")
		if err != nil {
			return "", err
		}
		registerAuditSecret(cmd, value)
		return value, nil
	}
	if env := os.Getenv("RDC_PASSWORD"); env != "" {
		if strings.TrimSpace(env) == "" {
			return "", usageErrorf("RDC_PASSWORD must not be empty or whitespace")
		}
		registerAuditSecret(cmd, env)
		return env, nil
	}
	return "", nil
}

func openPasswordFile(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("password-file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, usageErrorf("--password-file must name a regular file")
	}
	if info.Size() > maxSecretBytes {
		return nil, usageErrorf("--password-file exceeds %d bytes", maxSecretBytes)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("password-file: %w", err)
	}
	opened, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("password-file: %w", err)
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		file.Close()
		return nil, usageErrorf("--password-file must name a regular file")
	}
	return file, nil
}

func readPasswordSecret(r io.Reader, source string) (string, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxSecretBytes+1))
	if err != nil {
		return "", fmt.Errorf("%s: read failed", source)
	}
	if len(data) > maxSecretBytes {
		return "", usageErrorf("%s exceeds %d bytes", source, maxSecretBytes)
	}
	value := trimTrailingNewline(string(data))
	if strings.TrimSpace(value) == "" {
		return "", usageErrorf("%s input is empty or whitespace", source)
	}
	return value, nil
}

func trimTrailingNewline(s string) string {
	if strings.HasSuffix(s, "\r\n") {
		return s[:len(s)-2]
	}
	if strings.HasSuffix(s, "\n") || strings.HasSuffix(s, "\r") {
		return s[:len(s)-1]
	}
	return s
}

func flagChanged(cmd *cobra.Command, name string) bool {
	flag := cmd.Flags().Lookup(name)
	return flag != nil && flag.Changed
}

func flagBoolTrue(cmd *cobra.Command, name string) bool {
	flag := cmd.Flags().Lookup(name)
	if flag == nil || !flag.Changed {
		return false
	}
	val, err := cmd.Flags().GetBool(name)
	return err == nil && val
}

func flagString(cmd *cobra.Command, name string) (string, error) {
	flag := cmd.Flags().Lookup(name)
	if flag == nil {
		return "", fmt.Errorf("flag --%s is not defined", name)
	}
	return cmd.Flags().GetString(name)
}

func commonFlagString(cmd *cobra.Command, name string) string {
	if cmd == nil {
		return ""
	}
	if flag := cmd.Flags().Lookup(name); flag != nil {
		return flag.Value.String()
	}
	if flag := cmd.InheritedFlags().Lookup(name); flag != nil {
		return flag.Value.String()
	}
	if flag := cmd.PersistentFlags().Lookup(name); flag != nil {
		return flag.Value.String()
	}
	if root := cmd.Root(); root != nil && root != cmd {
		if flag := root.PersistentFlags().Lookup(name); flag != nil {
			return flag.Value.String()
		}
	}
	return ""
}

func getOTPFlag(cmd *cobra.Command) string {
	if cmd.Flags().Changed("otp") {
		val, _ := cmd.Flags().GetString("otp")
		registerAuditSecret(cmd, val)
		return val
	}
	val := os.Getenv("RDC_OTP")
	registerAuditSecret(cmd, val)
	return val
}

func getServerFlag(cmd *cobra.Command) string {
	val, _ := cmd.Flags().GetString("server")
	if val != "" {
		return val
	}
	if env := os.Getenv("RDC_SERVER"); env != "" {
		return env
	}
	if cfg, err := config.Load(); err == nil && cfg.Server != "" {
		return cfg.Server
	}
	return hbb.DefaultRendezvousServer
}

func getKeyFlag(cmd *cobra.Command) string {
	val, _ := cmd.Flags().GetString("key")
	if val != "" {
		registerAuditSecret(cmd, val)
		return val
	}
	if env := os.Getenv("RDC_KEY"); env != "" {
		registerAuditSecret(cmd, env)
		return env
	}
	if cfg, err := config.Load(); err == nil && tokenServerScope(getServerFlag(cmd)) == tokenServerScope(cfg.Server) {
		registerAuditSecret(cmd, cfg.Key)
		return cfg.Key
	}
	return ""
}

func getTokenFlag(cmd *cobra.Command) string {
	val, _ := cmd.Flags().GetString("token")
	if cmd.Flags().Changed("token") {
		registerAuditSecret(cmd, val)
		return val
	}
	if env := os.Getenv("RDC_TOKEN"); env != "" {
		registerAuditSecret(cmd, env)
		return env
	}
	cfg, err := config.Load()
	if err != nil {
		return ""
	}
	server := tokenServerScope(getServerFlag(cmd))
	if server != tokenServerScope(cfg.Server) {
		return ""
	}
	if cfg.AccessToken != "" {
		registerAuditSecret(cmd, cfg.AccessToken)
		return cfg.AccessToken
	}
	if server != tokenServerScope(hbb.DefaultRendezvousServer) {
		return ""
	}
	return guiAccessToken(cmd)
}

func guiAccessToken(cmd *cobra.Command) string {
	token := config.GUIAccessToken()
	registerAuditSecret(cmd, token)
	return token
}

func tokenServerScope(server string) string {
	if server == "" {
		server = hbb.DefaultRendezvousServer
	}
	trimmed := strings.TrimSpace(server)
	lower := strings.ToLower(trimmed)
	var wsURL string
	switch {
	case strings.HasPrefix(lower, "ws://"):
		wsURL = lower
	case strings.HasPrefix(lower, "wss://"):
		wsURL = lower
	case strings.HasPrefix(lower, "http://"):
		wsURL = "ws://" + lower[len("http://"):]
	case strings.HasPrefix(lower, "https://"):
		wsURL = "wss://" + lower[len("https://"):]
	}
	if wsURL != "" {
		if u, err := url.Parse(wsURL); err == nil && u.Host != "" {
			if u.Path == "" || u.Path == "/" {
				u.Path = "/ws/id"
			}
			return u.String()
		}
		return wsURL
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		host, port = trimmed, "21116"
	}
	return net.JoinHostPort(strings.ToLower(host), port)
}

func getTimeoutFlag(cmd *cobra.Command) time.Duration {
	val, _ := cmd.Flags().GetDuration("timeout")
	if val > 0 {
		return val
	}
	return 10 * time.Second
}

func isJSONFlag(cmd *cobra.Command) bool {
	val, _ := cmd.Flags().GetBool("json")
	return val
}

func isRelayFlag(cmd *cobra.Command) bool {
	val, _ := cmd.Flags().GetBool("relay")
	return val
}

func isYesFlag(cmd *cobra.Command) bool {
	val, err := strconv.ParseBool(commonFlagString(cmd, "yes"))
	return err == nil && val
}

func isTrustDeviceFlag(cmd *cobra.Command) bool {
	val, err := strconv.ParseBool(commonFlagString(cmd, "trust-device"))
	return err == nil && val
}
