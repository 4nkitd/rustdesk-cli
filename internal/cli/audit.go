package cli

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/4nkitd/rustdesk-cli/internal/config"
)

const (
	maxAuditErrorBytes   = 512
	maxAuditActionBytes  = 64
	maxAuditOutcomeBytes = 32
	maxAuditPeerBytes    = 256
	maxAuditServerBytes  = 512
)

type AuditEvent struct {
	Action     string `json:"action"`
	PeerID     string `json:"peer_id,omitempty"`
	Server     string `json:"server,omitempty"`
	Outcome    string `json:"outcome"`
	ExitCode   *int   `json:"exit_code,omitempty"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
}

type auditRecord struct {
	Version int    `json:"version"`
	Time    string `json:"time"`
	AuditEvent
}

var auditWriteMu sync.Mutex
var auditSecretMu sync.Mutex
var auditRegisteredSecrets = map[*cobra.Command][]string{}

func getAuditPath(cmd *cobra.Command) string {
	if path := commonFlagString(cmd, "audit-log"); path != "" {
		return path
	}
	return os.Getenv("RDC_AUDIT_LOG")
}

func writeAuditEvent(cmd *cobra.Command, event AuditEvent) error {
	auditWriteMu.Lock()
	defer auditWriteMu.Unlock()

	path := getAuditPath(cmd)
	if path == "" {
		return nil
	}
	parent := filepath.Dir(path)
	parentInfo, err := os.Stat(parent)
	if err != nil {
		return fmt.Errorf("audit-log: parent directory: %w", err)
	}
	if !parentInfo.IsDir() {
		return fmt.Errorf("audit-log: parent %s is not a directory", parent)
	}

	existed := false
	var info os.FileInfo
	info, err = os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("audit-log: refusing symlink %s", path)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("audit-log: refusing non-regular file %s", path)
		}
		existed = true
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("audit-log: %w", err)
	}

	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("audit-log: %w", err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return fmt.Errorf("audit-log: %w", err)
	}
	if !opened.Mode().IsRegular() {
		return fmt.Errorf("audit-log: refusing non-regular file %s", path)
	}
	if runtime.GOOS != "windows" && opened.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("audit-log: permissions %04o on %s are too open; run: chmod 600 %s", opened.Mode().Perm(), path, path)
	}
	if existed {
		if !os.SameFile(info, opened) {
			return fmt.Errorf("audit-log: %s changed while opening", path)
		}
	} else {
		after, statErr := os.Lstat(path)
		if statErr != nil || after.Mode()&os.ModeSymlink != 0 || !os.SameFile(opened, after) {
			return fmt.Errorf("audit-log: %s changed while opening", path)
		}
	}

	rec := auditRecord{
		Version:    1,
		Time:       time.Now().UTC().Format(time.RFC3339Nano),
		AuditEvent: cleanAuditEvent(cmd, event),
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("audit-log: encode: %w", err)
	}
	data = append(data, '\n')
	n, err := file.Write(data)
	if err != nil {
		return fmt.Errorf("audit-log: write: %w", err)
	}
	if n != len(data) {
		return fmt.Errorf("audit-log: short write")
	}
	return nil
}

func beginAudit(cmd *cobra.Command, event AuditEvent) error {
	event.Outcome = "started"
	event.ExitCode = nil
	event.Error = ""
	event.DurationMS = 0
	return writeAuditEvent(cmd, event)
}

func registerAuditSecret(cmd *cobra.Command, secret string) {
	if cmd == nil || secret == "" {
		return
	}
	root := cmd.Root()
	if root == nil {
		root = cmd
	}
	auditSecretMu.Lock()
	defer auditSecretMu.Unlock()
	for _, existing := range auditRegisteredSecrets[root] {
		if existing == secret {
			return
		}
	}
	auditRegisteredSecrets[root] = append(auditRegisteredSecrets[root], secret)
}

func finishAudit(cmd *cobra.Command, started time.Time, event AuditEvent, err error) error {
	event.DurationMS = time.Since(started).Milliseconds()
	if event.Outcome == "" {
		switch {
		case err == nil:
			event.Outcome = "success"
		case isPolicyError(err):
			event.Outcome = "denied"
		default:
			event.Outcome = "failure"
		}
	}
	if err != nil && event.Error == "" {
		event.Error = err.Error()
	}
	if auditErr := writeAuditEvent(cmd, event); auditErr != nil {
		if err != nil {
			return fmt.Errorf("%w (audit: %v)", err, auditErr)
		}
		return auditErr
	}
	return err
}

func cleanAuditEvent(cmd *cobra.Command, event AuditEvent) AuditEvent {
	variants := auditSecretVariants(cmd)
	redact := func(value string) string {
		if len(variants) == 0 {
			return value
		}
		pairs := make([]string, 0, len(variants)*2)
		for _, secret := range variants {
			if secret != "" {
				pairs = append(pairs, secret, "[redacted]")
			}
		}
		if len(pairs) == 0 {
			return value
		}
		return strings.NewReplacer(pairs...).Replace(value)
	}
	// Action and Outcome are trusted enums; sanitize and bound them without
	// allowing short user secrets to corrupt fields such as "success".
	enum := func(value string, max int) string {
		return truncateAuditText(sanitizeAuditText(value), max)
	}
	clean := func(value string, max int) string {
		if len(value) > max*8 {
			value = value[:max*8]
		}
		return truncateAuditText(sanitizeAuditText(redact(value)), max)
	}
	event.Action = enum(event.Action, maxAuditActionBytes)
	event.PeerID = clean(event.PeerID, maxAuditPeerBytes)
	server := clean(event.Server, maxAuditServerBytes)
	event.Server = sanitizeAuditServer(server)
	event.Outcome = enum(event.Outcome, maxAuditOutcomeBytes)
	event.Error = clean(event.Error, maxAuditErrorBytes)
	return event
}

func auditSecrets(cmd *cobra.Command) []string {
	seen := map[string]struct{}{}
	add := func(value string) {
		if value != "" {
			seen[value] = struct{}{}
		}
	}
	if cmd != nil {
		root := cmd.Root()
		if root == nil {
			root = cmd
		}
		auditSecretMu.Lock()
		for _, secret := range auditRegisteredSecrets[root] {
			add(secret)
		}
		auditSecretMu.Unlock()
	}
	for _, name := range []string{"password", "token", "otp", "key"} {
		add(commonFlagString(cmd, name))
	}
	for _, name := range []string{"RDC_PASSWORD", "RDC_TOKEN", "RDC_OTP", "RDC_KEY"} {
		add(os.Getenv(name))
	}
	if cfg, err := config.Load(); err == nil {
		add(cfg.AccessToken)
		add(cfg.Key)
		add(cfg.APIPassword)
		for _, peer := range cfg.Peers {
			add(peer.Password)
			add(peer.TrustedDeviceToken)
			add(peer.TrustedDeviceScope)
		}
	}
	add(config.GUIAccessToken())
	out := make([]string, 0, len(seen))
	for secret := range seen {
		out = append(out, secret)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

func auditSecretVariants(cmd *cobra.Command) []string {
	seen := map[string]struct{}{}
	add := func(value string) {
		if value != "" {
			seen[value] = struct{}{}
		}
	}
	var addVariants func(string)
	addVariants = func(value string) {
		if value == "" {
			return
		}
		add(value)
		sanitized := sanitizeAuditText(value)
		add(sanitized)
		if quoted := strconv.Quote(value); len(quoted) >= 2 {
			add(quoted[1 : len(quoted)-1])
		}
		if encoded, err := json.Marshal(value); err == nil && len(encoded) >= 2 {
			add(string(encoded[1 : len(encoded)-1]))
		}
		add(url.QueryEscape(value))
		add(url.PathEscape(value))
		if sanitized != value {
			add(url.QueryEscape(sanitized))
			add(url.PathEscape(sanitized))
		}
	}
	for _, secret := range auditSecrets(cmd) {
		addVariants(secret)
	}
	out := make([]string, 0, len(seen))
	for secret := range seen {
		out = append(out, secret)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

func sanitizeAuditText(value string) string {
	value = strings.ToValidUTF8(value, "\uFFFD")
	var b strings.Builder
	for _, r := range value {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case unicode.IsControl(r):
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func sanitizeAuditServer(value string) string {
	if !strings.Contains(value, "://") {
		return value
	}
	u, err := url.Parse(value)
	if err != nil {
		return value
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func truncateAuditText(value string, max int) string {
	if len(value) <= max {
		return value
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut]
}
