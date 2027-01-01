package cli

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/4nkitd/rustdesk-cli/internal/config"

	"github.com/spf13/cobra"
)

func newImportGuiCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "import-gui",
		Short: "import peers from local RustDesk installation",
		RunE:  runImport,
	}
	cmd.Flags().String("source", "", "path to RustDesk peers directory")
	cmd.Flags().Bool("force", false, "overwrite existing peer configuration")
	return cmd
}

func runImport(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	defer func() {
		err = finishAudit(cmd, started, AuditEvent{Action: "import_gui"}, err)
	}()
	if len(args) != 0 {
		return usageErrorf("usage: rdcli import-gui [--source <path>] [--force]")
	}
	if err := rejectTrustDeviceFlag(cmd); err != nil {
		return err
	}
	if err := enforcePolicyOperation(cmd, "config_write"); err != nil {
		return err
	}

	force, _ := cmd.Flags().GetBool("force")
	srcDir, err := resolveSourceDir(cmd)
	if err != nil {
		return fmt.Errorf("import-gui: %w", err)
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("import-gui: %w", err)
	}

	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return fmt.Errorf("import-gui: %w", err)
	}

	type importItem struct {
		id       string
		password string
		name     string
		info     map[string]string
		stale    string
	}
	var items []importItem
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".toml") {
			continue
		}

		filePath := filepath.Join(srcDir, entry.Name())
		id, password, name, info, err := parsePeerFile(filePath)
		if err != nil || id == "" {
			continue
		}
		items = append(items, importItem{
			id:       id,
			password: password,
			name:     name,
			info:     info,
			stale:    strings.TrimSuffix(entry.Name(), ".toml"),
		})
	}

	server := getServerFlag(cmd)
	for _, item := range items {
		if err := enforcePolicyTarget(cmd, cfg, item.id, server); err != nil {
			return fmt.Errorf("import-gui: %w", err)
		}
		if item.stale != item.id {
			if err := enforcePolicyTarget(cmd, cfg, item.stale, server); err != nil {
				return fmt.Errorf("import-gui: %w", err)
			}
		}
		registerAuditSecret(cmd, item.password)
	}

	if err := beginAudit(cmd, AuditEvent{Action: "import_gui", Server: server}); err != nil {
		return err
	}

	importedCount := 0
	if err := config.Update(func(fresh *config.Config) error {
		for _, item := range items {
			id, password, name, info := item.id, item.password, item.name, item.info
			if stale := item.stale; stale != id {
				migrateEncodedPeerID(fresh, stale, id)
			}

			existingPeer, exists := fresh.Peers[id]
			if exists && existingPeer.Password != "" && !force {
				continue
			}

			p := existingPeer
			p.Password = password
			if name != "" {
				p.Name = name
			}
			fresh.Peers[id] = p

			if platform := info["platform"]; platform != "" {
				fresh.AddTag(id, strings.ToLower(platform))
			} else if hostname := info["hostname"]; hostname != "" {
				fresh.AddTag(id, strings.ToLower(hostname))
			}

			importedCount++
		}
		return nil
	}); err != nil {
		return fmt.Errorf("import-gui: %w", err)
	}

	fmt.Fprintf(cmd.OutOrStdout(), "imported %d peers\n", importedCount)
	return nil
}

func resolveSourceDir(cmd *cobra.Command) (string, error) {
	src, _ := cmd.Flags().GetString("source")
	if src != "" {
		if strings.HasPrefix(src, "~/") || src == "~" {
			home, err := os.UserHomeDir()
			if err == nil {
				if src == "~" {
					src = home
				} else {
					src = filepath.Join(home, src[2:])
				}
			}
		}
		info, err := os.Stat(src)
		if err != nil || !info.IsDir() {
			return "", fmt.Errorf("source directory %q does not exist or is not a directory", src)
		}
		return src, nil
	}
	return detectRustDeskPeersDir()
}

func detectRustDeskPeersDir() (string, error) {
	if runtime.GOOS == "windows" {
		if dir, err := os.UserConfigDir(); err == nil {
			winPath := filepath.Join(dir, "RustDesk", "config", "peers")
			if info, err := os.Stat(winPath); err == nil && info.IsDir() {
				return winPath, nil
			}
		}
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("user home dir: %w", err)
	}

	macPath := filepath.Join(home, "Library", "Preferences", "com.carriez.RustDesk", "peers")
	if info, err := os.Stat(macPath); err == nil && info.IsDir() {
		return macPath, nil
	}

	linuxPath1 := filepath.Join(home, ".local", "share", "rustdesk", "peers")
	if info, err := os.Stat(linuxPath1); err == nil && info.IsDir() {
		return linuxPath1, nil
	}

	linuxPath2 := filepath.Join(home, ".config", "rustdesk", "peers")
	if info, err := os.Stat(linuxPath2); err == nil && info.IsDir() {
		return linuxPath2, nil
	}

	return "", fmt.Errorf("no RustDesk peers directory found")
}

// RustDesk names the file of a peer whose ID contains <>:/\|?* "base64_" plus
// the padded standard base64 of the ID, and decodes it when it lists peers
// (PeerConfig::path and PeerConfig::peers in hbb_common config.rs). Decoding is
// as strict as the libsodium call RustDesk makes: no stray bits and no bytes
// outside the alphabet. A name that fails, does not decode to UTF-8, or decodes
// to an ID RustDesk would not have encoded yields an empty ID, which import
// skips: RustDesk loads such an ID from <id>.toml, never from this file.
func decodeRustDeskPeerID(name string) string {
	encoded, ok := strings.CutPrefix(name, "base64_")
	if !ok || encoded == "" {
		return name
	}
	if strings.ContainsAny(encoded, "\r\n") {
		return ""
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || !utf8.Valid(decoded) || !strings.ContainsAny(string(decoded), `<>:/\|?*`) {
		return ""
	}
	return string(decoded)
}

// Builds before encoded names were decoded stored the file name itself as the
// ID. Move that entry onto the decoded ID, or the two make every name and tag
// that matches them ambiguous. The decoded entry's values win; the stale one
// only fills what it lacks.
func migrateEncodedPeerID(cfg *config.Config, stale, id string) {
	if old, ok := cfg.Peers[stale]; ok {
		p := cfg.Peers[id]
		if p.Name == "" {
			p.Name = old.Name
		}
		if p.Password == "" {
			p.Password = old.Password
		}
		if p.TrustedDeviceToken == "" && p.TrustedDeviceScope == "" {
			p.TrustedDeviceToken = old.TrustedDeviceToken
			p.TrustedDeviceScope = old.TrustedDeviceScope
		}
		cfg.Peers[id] = p
		delete(cfg.Peers, stale)
	}
	for _, tag := range cfg.TagsFor(stale) {
		cfg.AddTag(id, tag)
	}
	delete(cfg.Tags, stale)
}

func parsePeerFile(path string) (id, password, name string, info map[string]string, err error) {
	filename := filepath.Base(path)
	if !strings.HasSuffix(filename, ".toml") {
		return "", "", "", nil, fmt.Errorf("not a toml file")
	}
	id = decodeRustDeskPeerID(strings.TrimSuffix(filename, ".toml"))

	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", "", nil, err
	}

	info = make(map[string]string)
	lines := strings.Split(string(data), "\n")

	var inPasswordArray bool
	var passwordBytes []byte
	var currentSection string
	var alias string

	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if inPasswordArray {
			idx := strings.Index(line, "]")
			sub := line
			if idx >= 0 {
				sub = line[:idx]
				inPasswordArray = false
			}
			parseBytes(sub, &passwordBytes)
			continue
		}

		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			currentSection = strings.TrimSuffix(strings.TrimPrefix(line, "["), "]")
			currentSection = strings.TrimSpace(currentSection)
			continue
		}

		if currentSection == "" {
			if strings.HasPrefix(line, "password") {
				eq := strings.Index(line, "=")
				if eq >= 0 {
					rest := strings.TrimSpace(line[eq+1:])
					if bracket := strings.Index(rest, "["); bracket >= 0 {
						afterBracket := rest[bracket+1:]
						idx := strings.Index(afterBracket, "]")
						if idx >= 0 {
							parseBytes(afterBracket[:idx], &passwordBytes)
						} else {
							parseBytes(afterBracket, &passwordBytes)
							inPasswordArray = true
						}
					}
				}
			}
		} else if currentSection == "info" {
			eq := strings.Index(line, "=")
			if eq >= 0 {
				k := strings.TrimSpace(line[:eq])
				v := strings.TrimSpace(line[eq+1:])
				info[k] = parseTOMLString(v)
			}
		} else if currentSection == "options" {
			if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "alias" {
				alias = strings.TrimSpace(parseTOMLString(v))
			}
		}
	}

	password = string(passwordBytes)

	username := info["username"]
	hostname := info["hostname"]
	if alias != "" {
		name = alias
	} else if username != "" && hostname != "" {
		name = username + "-" + hostname
	} else if username != "" {
		name = username
	} else if hostname != "" {
		name = hostname
	}

	return id, password, name, info, nil
}

func parseBytes(s string, out *[]byte) {
	if idx := strings.Index(s, "#"); idx >= 0 {
		s = s[:idx]
	}
	parts := strings.Split(s, ",")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if quoted, err := strconv.Unquote(p); err == nil && len(quoted) == 1 {
			*out = append(*out, quoted[0])
			continue
		}
		val, err := strconv.Atoi(p)
		if err == nil && val >= 0 && val <= 255 {
			*out = append(*out, byte(val))
		}
	}
}

// parseTOMLString reads a value from RustDesk's own peer files. A '#' is only a
// comment outside a quoted string, so the quoted form is matched first.
func parseTOMLString(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') {
		if end := strings.IndexByte(v[1:], v[0]); end >= 0 {
			return v[1 : end+1]
		}
	}
	if idx := strings.Index(v, "#"); idx >= 0 {
		v = strings.TrimSpace(v[:idx])
	}
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			return v[1 : len(v)-1]
		}
	}
	return v
}
