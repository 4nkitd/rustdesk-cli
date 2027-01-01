package config

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
)

// MaxConfigBytes caps how large an existing config file may be before Load or
// `rdcli config check` refuses to process it.
const MaxConfigBytes = 1 << 20

type Peer struct {
	Name     string
	Password string
	// AllowInsecure accepts unencrypted connections to this peer when its ID is
	// a direct IP address.
	AllowInsecure bool
	// TrustedDeviceToken is an encrypted 32-byte v2 trusted-device credential.
	TrustedDeviceToken string
	// TrustedDeviceScope binds the credential to one server and peer identity.
	TrustedDeviceScope string
}

type Config struct {
	Server      string
	Key         string
	AccessToken string
	APIServer   string
	APIUsername string
	APIPassword string
	Peers       map[string]Peer
	Tags        map[string][]string
}

func Path() string {
	if p := os.Getenv("RDC_CONFIG"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "config.toml"
	}
	return filepath.Join(home, ".config", "rdcli", "config.toml")
}

// configMu serializes in-process config file reads and writes. Load takes the
// read lock so concurrent readers never observe a partial atomic replacement,
// while Save and Update take the write lock so updates cannot be lost or race
// with an open read on Windows. It does not provide a cross-process lock and
// is non-reentrant: Update callbacks must not call Load, Save, or Update.
var configMu sync.RWMutex

func Load() (*Config, error) {
	configMu.RLock()
	defer configMu.RUnlock()
	return loadLocked()
}

func loadLocked() (*Config, error) {
	cfg := &Config{Peers: map[string]Peer{}, Tags: map[string][]string{}}
	path := Path()
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return nil, fmt.Errorf("config: stat %s: %w", path, err)
	}
	if err := checkRegularFile(path, info, info.Size()); err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("config: stat %s: %w", path, err)
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, fmt.Errorf("config: %s changed while reading", path)
	}
	data, err := io.ReadAll(io.LimitReader(file, MaxConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	if len(data) > MaxConfigBytes {
		return nil, fmt.Errorf("config: %s is larger than %d bytes", path, MaxConfigBytes)
	}
	if err := cfg.parse(data); err != nil {
		return nil, fmt.Errorf("config: parse %s: %w", path, err)
	}
	return cfg, nil
}

func checkRegularFile(path string, info os.FileInfo, size int64) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("config: refusing symlink %s; config must be a regular file", path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("config: refusing non-regular file %s", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("config: %s permissions %04o are too open; run: chmod 600 %s", path, info.Mode().Perm(), path)
	}
	if size > MaxConfigBytes {
		return fmt.Errorf("config: %s is larger than %d bytes", path, MaxConfigBytes)
	}
	return nil
}

func (c *Config) parse(data []byte) error {
	section := ""
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			header := strings.TrimSuffix(strings.TrimPrefix(line, "["), "]")
			header = strings.TrimSpace(header)
			switch {
			case header == "tags":
				section = "tags"
			case strings.HasPrefix(header, "peers."):
				id, err := unquote(strings.TrimSpace(strings.TrimPrefix(header, "peers.")))
				if err != nil {
					return err
				}
				section = "peer:" + id
			default:
				section = ""
			}
			continue
		}
		key, value, ok := splitKeyValue(line)
		if !ok {
			continue
		}
		switch {
		case section == "tags":
			id, err := unquote(key)
			if err != nil {
				return err
			}
			tags, err := parseStringArray(value)
			if err != nil {
				return err
			}
			sort.Strings(tags)
			c.Tags[id] = tags
		case strings.HasPrefix(section, "peer:"):
			id := strings.TrimPrefix(section, "peer:")
			p := c.Peers[id]
			switch key {
			case "password":
				p.Password = parseString(value)
			case "name":
				p.Name = parseString(value)
			case "allow_insecure":
				allow, err := parseBool(value)
				if err != nil {
					return fmt.Errorf("peer %q: allow_insecure: %w", id, err)
				}
				p.AllowInsecure = allow
			case "trusted_device_token":
				p.TrustedDeviceToken = parseString(value)
			case "trusted_device_scope":
				p.TrustedDeviceScope = parseString(value)
			}
			c.Peers[id] = p
		default:
			switch key {
			case "server":
				c.Server = parseString(value)
			case "key":
				c.Key = parseString(value)
			case "access_token":
				c.AccessToken = parseString(value)
			case "api_server":
				c.APIServer = parseString(value)
			case "api_username":
				c.APIUsername = parseString(value)
			case "api_password":
				c.APIPassword = parseString(value)
			}
		}
	}
	return nil
}

func (c *Config) Save() error {
	configMu.Lock()
	defer configMu.Unlock()
	return c.saveLocked()
}

func (c *Config) saveLocked() error {
	var b strings.Builder
	b.WriteString("server = ")
	b.WriteString(quote(c.Server))
	b.WriteByte('\n')
	b.WriteString("key = ")
	b.WriteString(quote(c.Key))
	b.WriteByte('\n')
	b.WriteString("access_token = ")
	b.WriteString(quote(c.AccessToken))
	b.WriteByte('\n')
	b.WriteString("api_server = ")
	b.WriteString(quote(c.APIServer))
	b.WriteByte('\n')
	b.WriteString("api_username = ")
	b.WriteString(quote(c.APIUsername))
	b.WriteByte('\n')
	b.WriteString("api_password = ")
	b.WriteString(quote(c.APIPassword))
	b.WriteByte('\n')

	peerIDs := sortedKeys(c.Peers)
	for _, id := range peerIDs {
		b.WriteByte('\n')
		b.WriteString("[peers.")
		b.WriteString(quote(id))
		b.WriteString("]\n")
		p := c.Peers[id]
		b.WriteString("password = ")
		b.WriteString(quote(p.Password))
		b.WriteByte('\n')
		if p.Name != "" {
			b.WriteString("name = ")
			b.WriteString(quote(p.Name))
			b.WriteByte('\n')
		}
		if p.AllowInsecure {
			b.WriteString("allow_insecure = true\n")
		}
		if p.TrustedDeviceToken != "" {
			b.WriteString("trusted_device_token = ")
			b.WriteString(quote(p.TrustedDeviceToken))
			b.WriteByte('\n')
		}
		if p.TrustedDeviceScope != "" {
			b.WriteString("trusted_device_scope = ")
			b.WriteString(quote(p.TrustedDeviceScope))
			b.WriteByte('\n')
		}
	}

	tagIDs := sortedStringKeys(c.Tags)
	if len(tagIDs) > 0 {
		b.WriteByte('\n')
		b.WriteString("[tags]\n")
		for _, id := range tagIDs {
			b.WriteString(quote(id))
			b.WriteString(" = [")
			for i, t := range c.Tags[id] {
				if i > 0 {
					b.WriteString(", ")
				}
				b.WriteString(quote(t))
			}
			b.WriteString("]\n")
		}
	}

	path := Path()
	dir := filepath.Dir(path)
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("config: refusing to replace non-regular file %s", path)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("config: stat %s: %w", path, err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("config: mkdir %s: %w", dir, err)
	}
	file, err := os.CreateTemp(dir, ".rdcli-config-*")
	if err != nil {
		return fmt.Errorf("config: create temporary file for %s: %w", path, err)
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := file.Chmod(0o600); err != nil {
		return fmt.Errorf("config: chmod temporary file for %s: %w", path, err)
	}
	if _, err := file.WriteString(b.String()); err != nil {
		return fmt.Errorf("config: write %s: %w", path, err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("config: sync %s: %w", path, err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("config: close %s: %w", path, err)
	}
	// Rename replaces the directory entry without following a destination symlink.
	if err := os.Rename(file.Name(), path); err != nil {
		return fmt.Errorf("config: replace %s: %w", path, err)
	}
	return nil
}

func (c *Config) PasswordForPeer(id string) string {
	if p, ok := c.Peers[id]; ok {
		return p.Password
	}
	return ""
}

// TagsFor returns a defensive copy so the stored slice is never shared.
func (c *Config) TagsFor(id string) []string {
	tags := c.Tags[id]
	if len(tags) == 0 {
		return nil
	}
	return append([]string(nil), tags...)
}

func (c *Config) AddTag(id, tag string) {
	for _, t := range c.Tags[id] {
		if t == tag {
			return
		}
	}
	next := make([]string, 0, len(c.Tags[id])+1)
	next = append(next, c.Tags[id]...)
	next = append(next, tag)
	sort.Strings(next)
	c.Tags[id] = next
}

func (c *Config) RemoveTag(id, tag string) {
	// An entry that exists but is empty, such as a hand-written `"id" = []`,
	// must still be removable: it otherwise shows up forever as a device with
	// no name and no tags.
	tags, ok := c.Tags[id]
	if !ok {
		return
	}
	next := make([]string, 0, len(tags))
	for _, t := range tags {
		if t != tag {
			next = append(next, t)
		}
	}
	if len(next) == 0 {
		delete(c.Tags, id)
		return
	}
	c.Tags[id] = next
}

func (c *Config) SetPeersPassword(id, pw string) {
	p := c.Peers[id]
	p.Password = pw
	c.Peers[id] = p
}

func (c *Config) SetAccessToken(token string) {
	c.AccessToken = token
}

func (c *Config) SetTrustedDevice(id, token, scope string) {
	p := c.Peers[id]
	p.TrustedDeviceToken = token
	p.TrustedDeviceScope = scope
	c.Peers[id] = p
}

func (c *Config) ClearTrustedDevice(id string) bool {
	p, ok := c.Peers[id]
	if !ok || (p.TrustedDeviceToken == "" && p.TrustedDeviceScope == "") {
		return false
	}
	p.TrustedDeviceToken = ""
	p.TrustedDeviceScope = ""
	c.Peers[id] = p
	return true
}

// ClearTrustedDeviceIf clears a trusted-device entry only when its stored token
// and scope still match the rejected credential.
func (c *Config) ClearTrustedDeviceIf(id, token, scope string) bool {
	p, ok := c.Peers[id]
	if !ok || token == "" || p.TrustedDeviceToken != token || p.TrustedDeviceScope != scope {
		return false
	}
	p.TrustedDeviceToken = ""
	p.TrustedDeviceScope = ""
	c.Peers[id] = p
	return true
}

func (c *Config) TrustedDevice(id string) (token, scope string, ok bool) {
	p, exists := c.Peers[id]
	if !exists || p.TrustedDeviceToken == "" {
		return "", "", false
	}
	return p.TrustedDeviceToken, p.TrustedDeviceScope, true
}

// Update reloads the config under the in-process write lock, applies fn, and
// replaces the config file atomically. It serializes concurrent Update callers
// and excludes concurrent Load in this process only; there is no cross-process
// lock, so separate processes can still lose updates. Save rewrites the
// normalized file and drops comments and unknown keys. configMu is
// non-reentrant: fn must not call Load, Save, or Update.
func Update(fn func(*Config) error) error {
	configMu.Lock()
	defer configMu.Unlock()
	cfg, err := loadLocked()
	if err != nil {
		return err
	}
	if err := fn(cfg); err != nil {
		return err
	}
	return cfg.saveLocked()
}

// GUIAccessToken returns the access token stored by the RustDesk desktop app
// (RustDesk_local.toml [options] access_token), or empty if not logged in.
func GUIAccessToken() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	candidates := []string{
		filepath.Join(home, "Library", "Preferences", "com.carriez.RustDesk", "RustDesk_local.toml"),
		filepath.Join(home, ".config", "rustdesk", "RustDesk_local.toml"),
		filepath.Join(home, ".local", "share", "rustdesk", "RustDesk_local.toml"),
	}
	if runtime.GOOS == "windows" {
		if dir, err := os.UserConfigDir(); err == nil {
			candidates = append(candidates, filepath.Join(dir, "RustDesk", "config", "RustDesk_local.toml"))
		}
	}
	for _, p := range candidates {
		if tok := parseLocalAccessToken(p); tok != "" {
			return tok
		}
	}
	return ""
}

func parseLocalAccessToken(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	inOptions := false
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "[") {
			inOptions = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "["), "]")) == "options"
			continue
		}
		if !inOptions {
			continue
		}
		// The desktop app's [options] table is an open key space, so the key
		// has to match exactly: a prefix match lets a neighbour such as
		// access_token_expiry answer with a value used as a bearer token.
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != "access_token" {
			continue
		}
		return strings.Trim(strings.TrimSpace(value), "'\"")
	}
	return ""
}

func parseString(value string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, `"`) {
		if end := findClosingQuote(value); end >= 0 {
			s, err := unquote(value[:end+1])
			if err == nil {
				return s
			}
		}
	}
	if idx := strings.Index(value, "#"); idx >= 0 {
		value = strings.TrimSpace(value[:idx])
	}
	s, _ := unquote(value)
	return s
}

func parseBool(value string) (bool, error) {
	if idx := strings.Index(value, "#"); idx >= 0 {
		value = value[:idx]
	}
	switch strings.TrimSpace(value) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("expected true or false")
}

// parseStringArray scans a single-line array of quoted strings. Splitting on
// "," or truncating at "#" is wrong: both are legal inside a quoted value and
// the writer emits them unescaped.
func parseStringArray(value string) ([]string, error) {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "[") {
		return nil, fmt.Errorf("expected array, got %q", value)
	}
	var out []string
	wantValue := true
	for i := 1; ; {
		for i < len(value) && (value[i] == ' ' || value[i] == '\t') {
			i++
		}
		if i >= len(value) {
			return nil, fmt.Errorf("unclosed array %q", value)
		}
		switch value[i] {
		case ']':
			return out, nil
		case ',':
			if wantValue {
				return nil, fmt.Errorf("unexpected %q in array %q", ",", value)
			}
			wantValue = true
			i++
		case '"':
			if !wantValue {
				return nil, fmt.Errorf("missing %q between array values in %q", ",", value)
			}
			end := findClosingQuote(value[i:])
			if end < 0 {
				return nil, fmt.Errorf("unterminated string in array %q", value)
			}
			s, err := unquote(value[i : i+end+1])
			if err != nil {
				return nil, err
			}
			out = append(out, s)
			i += end + 1
			wantValue = false
		default:
			return nil, fmt.Errorf("unquoted value in array %q", value)
		}
	}
}

// splitKeyValue skips a quoted key before looking for "=": the writer quotes
// [tags] IDs, and an ID can contain "=", as RustDesk's base64_ peer file names
// do in their padding.
func splitKeyValue(line string) (key, value string, ok bool) {
	if strings.HasPrefix(line, `"`) {
		if end := findClosingQuote(line); end >= 0 {
			if rest, found := strings.CutPrefix(strings.TrimSpace(line[end+1:]), "="); found {
				return line[:end+1], strings.TrimSpace(rest), true
			}
		}
	}
	key, value, ok = strings.Cut(line, "=")
	return strings.TrimSpace(key), strings.TrimSpace(value), ok
}

func findClosingQuote(s string) int {
	for i := 1; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '"' {
			return i
		}
	}
	return -1
}

func unquote(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var b strings.Builder
		inner := s[1 : len(s)-1]
		for i := 0; i < len(inner); i++ {
			ch := inner[i]
			if ch == '\\' && i+1 < len(inner) {
				i++
				switch inner[i] {
				case '"':
					b.WriteByte('"')
				case '\\':
					b.WriteByte('\\')
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				default:
					b.WriteByte(inner[i])
				}
				continue
			}
			b.WriteByte(ch)
		}
		return b.String(), nil
	}
	return s, nil
}

func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func sortedKeys(m map[string]Peer) []string {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func sortedStringKeys(m map[string][]string) []string {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
