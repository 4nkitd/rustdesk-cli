package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"unicode"

	"github.com/4nkitd/rustdesk-cli/internal/config"

	"github.com/spf13/cobra"
)

const maxPolicyBytes = 1 << 20

type PolicyError struct {
	msg string
}

func (e *PolicyError) Error() string { return e.msg }

func policyErrorf(format string, args ...any) error {
	return &PolicyError{msg: fmt.Sprintf(format, args...)}
}

func isPolicyError(err error) bool {
	var pe *PolicyError
	return errors.As(err, &pe)
}

type optionalStringList struct {
	set    bool
	values []string
}

func (o *optionalStringList) UnmarshalJSON(data []byte) error {
	o.set = true
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return errors.New("must be an array of strings")
	}
	var values []string
	if err := json.Unmarshal(trimmed, &values); err != nil {
		return err
	}
	o.values = values
	return nil
}

type optionalBool struct {
	set   bool
	value bool
}

func (o *optionalBool) UnmarshalJSON(data []byte) error {
	o.set = true
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return errors.New("must be a boolean")
	}
	var value bool
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return err
	}
	o.value = value
	return nil
}

type policyDocument struct {
	Version        int                `json:"version"`
	AllowedServers optionalStringList `json:"allowed_servers"`
	AllowedPeers   optionalStringList `json:"allowed_peers"`
	AllowedTags    optionalStringList `json:"allowed_tags"`
	ReadOnly       optionalBool       `json:"read_only"`
	AllowExec      optionalBool       `json:"allow_exec"`
	AllowTunnel    optionalBool       `json:"allow_tunnel"`
	AllowCopy      optionalBool       `json:"allow_copy"`
	AllowFileMut   optionalBool       `json:"allow_file_mutation"`
	AllowShot      optionalBool       `json:"allow_screenshot"`
	AllowClipGet   optionalBool       `json:"allow_clipboard_get"`
	AllowClipSet   optionalBool       `json:"allow_clipboard_set"`
	AllowConfWrite optionalBool       `json:"allow_config_write"`
	AllowInsecure  optionalBool       `json:"allow_insecure"`
}

type policy struct {
	allowedServers map[string]struct{}
	allowedPeers   map[string]struct{}
	allowedTags    []string
	readOnly       bool
	allow          map[string]bool
}

var policyReadOnlyDenied = map[string]bool{
	"exec":          true,
	"tunnel":        true,
	"copy":          true,
	"file_mutation": true,
	"clipboard_set": true,
	"config_write":  true,
}

func defaultPolicyAllow() map[string]bool {
	return map[string]bool{
		"exec":          true,
		"tunnel":        true,
		"copy":          true,
		"file_mutation": true,
		"screenshot":    true,
		"clipboard_get": true,
		"clipboard_set": true,
		"config_write":  true,
		"insecure":      false,
	}
}

func getPolicyPath(cmd *cobra.Command) string {
	if path := commonFlagString(cmd, "policy"); path != "" {
		return path
	}
	return os.Getenv("RDC_POLICY")
}

func enforcePolicyOperation(cmd *cobra.Command, operation string) error {
	p, err := loadPolicy(cmd)
	if err != nil {
		return err
	}
	if p == nil {
		return nil
	}
	return p.checkOperation(operation)
}

func enforcePolicyTarget(cmd *cobra.Command, cfg *config.Config, peerID, server string) error {
	p, err := loadPolicy(cmd)
	if err != nil {
		return err
	}
	if p == nil {
		return nil
	}
	if err := p.checkServer(server); err != nil {
		return err
	}
	return p.checkPeer(cfg, peerID)
}

func enforcePolicyServer(cmd *cobra.Command, server string) error {
	p, err := loadPolicy(cmd)
	if err != nil {
		return err
	}
	if p == nil {
		return nil
	}
	return p.checkServer(server)
}

// enforcePolicyAPIServer applies allowed_servers to the configured address-book
// API endpoint before any API login or address-book request is made. The API
// URL is normalized to lowercase host:port with default port 443 for https and
// 80 for http; allowed_servers entries are normalized by tokenServerScope, so
// entries without a port default to the rendezvous port 21116 and an API server
// must be listed with its explicit port (for example "api.example.com:443").
func enforcePolicyAPIServer(cmd *cobra.Command, apiServer string) error {
	p, err := loadPolicy(cmd)
	if err != nil {
		return err
	}
	if p == nil {
		return nil
	}
	return p.checkAPIServer(apiServer)
}

// filterPolicyPeers returns the subset of peer IDs allowed by the policy's
// allowed_peers/allowed_tags restrictions. Policy errors are returned; denied
// peers are silently omitted so callers can avoid probing or displaying them.
func filterPolicyPeers(cmd *cobra.Command, cfg *config.Config, ids []string) ([]string, error) {
	p, err := loadPolicy(cmd)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return append([]string(nil), ids...), nil
	}
	allowed := make([]string, 0, len(ids))
	for _, id := range ids {
		if p.checkPeer(cfg, id) == nil {
			allowed = append(allowed, id)
		}
	}
	return allowed, nil
}

type policyCacheEntry struct {
	policy *policy
	err    error
}

type policyCache struct {
	mu     sync.Mutex
	byPath map[string]policyCacheEntry
}

var policyCaches sync.Map

func loadPolicy(cmd *cobra.Command) (*policy, error) {
	path := getPolicyPath(cmd)
	if path == "" {
		return nil, nil
	}
	if cmd == nil {
		return readPolicyFile(path)
	}
	root := cmd.Root()
	if root == nil {
		root = cmd
	}
	cacheValue, _ := policyCaches.LoadOrStore(root, &policyCache{byPath: map[string]policyCacheEntry{}})
	cache := cacheValue.(*policyCache)
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if entry, ok := cache.byPath[path]; ok {
		return entry.policy, entry.err
	}
	p, err := readPolicyFile(path)
	cache.byPath[path] = policyCacheEntry{policy: p, err: err}
	return p, err
}

func readPolicyFile(path string) (*policy, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("policy: refusing symlink %s; policy must be a regular file", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("policy: refusing non-regular file %s", path)
	}
	if info.Size() > maxPolicyBytes {
		return nil, fmt.Errorf("policy: %s exceeds %d bytes", path, maxPolicyBytes)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, fmt.Errorf("policy: %s changed while reading", path)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxPolicyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("policy: read %s: %w", path, err)
	}
	if len(data) > maxPolicyBytes {
		return nil, fmt.Errorf("policy: %s exceeds %d bytes", path, maxPolicyBytes)
	}
	return parsePolicy(data)
}

func parsePolicy(data []byte) (*policy, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var doc policyDocument
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("policy: empty policy file")
		}
		return nil, fmt.Errorf("policy: invalid JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("policy: trailing JSON data")
		}
		return nil, fmt.Errorf("policy: trailing JSON data: %w", err)
	}
	if doc.Version != 1 {
		return nil, fmt.Errorf("policy: version must be 1, got %d", doc.Version)
	}

	p := &policy{
		readOnly: doc.ReadOnly.value,
		allow:    defaultPolicyAllow(),
	}
	if doc.AllowExec.set {
		p.allow["exec"] = doc.AllowExec.value
	}
	if doc.AllowTunnel.set {
		p.allow["tunnel"] = doc.AllowTunnel.value
	}
	if doc.AllowCopy.set {
		p.allow["copy"] = doc.AllowCopy.value
	}
	if doc.AllowFileMut.set {
		p.allow["file_mutation"] = doc.AllowFileMut.value
	}
	if doc.AllowShot.set {
		p.allow["screenshot"] = doc.AllowShot.value
	}
	if doc.AllowClipGet.set {
		p.allow["clipboard_get"] = doc.AllowClipGet.value
	}
	if doc.AllowClipSet.set {
		p.allow["clipboard_set"] = doc.AllowClipSet.value
	}
	if doc.AllowConfWrite.set {
		p.allow["config_write"] = doc.AllowConfWrite.value
	}
	if doc.AllowInsecure.set {
		p.allow["insecure"] = doc.AllowInsecure.value
	}

	if doc.AllowedServers.set {
		if len(doc.AllowedServers.values) == 0 {
			return nil, errors.New("policy: allowed_servers must not be empty")
		}
		p.allowedServers = make(map[string]struct{}, len(doc.AllowedServers.values))
		for _, entry := range doc.AllowedServers.values {
			if err := validatePolicyEntry("allowed_servers", entry); err != nil {
				return nil, err
			}
			p.allowedServers[tokenServerScope(entry)] = struct{}{}
		}
	}
	if doc.AllowedPeers.set {
		if len(doc.AllowedPeers.values) == 0 {
			return nil, errors.New("policy: allowed_peers must not be empty")
		}
		p.allowedPeers = make(map[string]struct{}, len(doc.AllowedPeers.values))
		for _, entry := range doc.AllowedPeers.values {
			if err := validatePolicyEntry("allowed_peers", entry); err != nil {
				return nil, err
			}
			p.allowedPeers[entry] = struct{}{}
		}
	}
	if doc.AllowedTags.set {
		if len(doc.AllowedTags.values) == 0 {
			return nil, errors.New("policy: allowed_tags must not be empty")
		}
		p.allowedTags = make([]string, 0, len(doc.AllowedTags.values))
		for _, entry := range doc.AllowedTags.values {
			if err := validatePolicyEntry("allowed_tags", entry); err != nil {
				return nil, err
			}
			p.allowedTags = append(p.allowedTags, entry)
		}
	}
	return p, nil
}

func validatePolicyEntry(field, value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("policy: %s entries must not be empty or whitespace", field)
	}
	if value != strings.TrimSpace(value) {
		return fmt.Errorf("policy: %s entries must not have leading or trailing whitespace", field)
	}
	if strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return fmt.Errorf("policy: %s entries must not contain control characters", field)
	}
	return nil
}

func (p *policy) checkOperation(operation string) error {
	op := strings.ToLower(strings.TrimSpace(operation))
	allowed, known := p.allow[op]
	if !known {
		return policyErrorf("policy: unknown operation %q", operation)
	}
	if p.readOnly && policyReadOnlyDenied[op] {
		return policyErrorf("policy: operation %q is denied because read_only is enabled", op)
	}
	if !allowed {
		if op == "insecure" {
			return policyErrorf("policy: operation %q is denied by policy (allow_insecure is false)", op)
		}
		return policyErrorf("policy: operation %q is denied by policy", op)
	}
	return nil
}

func (p *policy) checkServer(server string) error {
	if p.allowedServers == nil {
		return nil
	}
	if _, ok := p.allowedServers[tokenServerScope(server)]; !ok {
		return policyErrorf("policy: rendezvous server is not allowed by policy")
	}
	return nil
}

func (p *policy) checkAPIServer(apiServer string) error {
	if p.allowedServers == nil || apiServer == "" {
		return nil
	}
	scope, ok := apiServerScope(apiServer)
	if !ok {
		return policyErrorf("policy: api server is not allowed by policy")
	}
	if _, allowed := p.allowedServers[scope]; !allowed {
		return policyErrorf("policy: api server is not allowed by policy")
	}
	return nil
}

func apiServerScope(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Hostname() == "" {
		return "", false
	}
	port := u.Port()
	switch strings.ToLower(u.Scheme) {
	case "https":
		if port == "" {
			port = "443"
		}
	case "http":
		if port == "" {
			port = "80"
		}
	default:
		return "", false
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port), true
}

func (p *policy) checkPeer(cfg *config.Config, peerID string) error {
	if p.allowedPeers == nil && p.allowedTags == nil {
		return nil
	}
	allowed := false
	if p.allowedPeers != nil {
		_, allowed = p.allowedPeers[peerID]
	}
	if !allowed && p.allowedTags != nil && cfg != nil && peerID != "" {
		for _, configured := range cfg.TagsFor(peerID) {
			for _, want := range p.allowedTags {
				if strings.EqualFold(configured, want) {
					allowed = true
					break
				}
			}
			if allowed {
				break
			}
		}
	}
	if !allowed {
		return policyErrorf("policy: peer %q is not allowed by policy", sanitizePolicyText(peerID))
	}
	return nil
}

func sanitizePolicyText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
