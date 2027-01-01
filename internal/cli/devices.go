package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/4nkitd/rustdesk-cli/internal/config"
	"github.com/4nkitd/rustdesk-cli/internal/hbb"

	"github.com/spf13/cobra"
)

type deviceJSON struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Tags     []string `json:"tags"`
	Online   bool     `json:"online"`
	Platform string   `json:"platform"`
	LastSeen string   `json:"last_seen"`
	Source   string   `json:"source"`
}

type devicesJSON struct {
	Version int          `json:"version"`
	Devices []deviceJSON `json:"devices"`
}

func newDevicesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "devices",
		Short: "list machines",
		RunE:  runDevices,
	}
	cmd.Flags().String("tag", "", "filter devices by tag")
	cmd.Flags().Bool("online", false, "filter online devices")

	searchCmd := &cobra.Command{
		Use:   "search <query>",
		Short: "search devices by id/name/tag",
		RunE:  runDevicesSearch,
	}
	cmd.AddCommand(searchCmd)
	return cmd
}

func runDevices(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	defer func() {
		err = finishAudit(cmd, started, AuditEvent{Action: "devices", Server: getServerFlag(cmd)}, err)
	}()
	defer func() { err = emitJSONError(cmd, err) }()
	if len(args) != 0 {
		return usageErrorf("usage: rdcli devices [--tag <tag>] [--online] [--json]")
	}
	if err := rejectTrustDeviceFlag(cmd); err != nil {
		return err
	}
	tagFilter, _ := cmd.Flags().GetString("tag")
	onlineOnly, _ := cmd.Flags().GetBool("online")

	devs, err := listDevices(cmd, "", tagFilter, onlineOnly)
	if err != nil {
		return fmt.Errorf("devices: %w", err)
	}
	if err := printDevices(cmd, devs); err != nil {
		return fmt.Errorf("devices: %w", err)
	}
	return nil
}

func runDevicesSearch(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	defer func() {
		err = finishAudit(cmd, started, AuditEvent{Action: "devices_search", Server: getServerFlag(cmd)}, err)
	}()
	defer func() { err = emitJSONError(cmd, err) }()
	if len(args) != 1 {
		return usageErrorf("usage: rdcli devices search <query> [--json]")
	}
	if err := rejectTrustDeviceFlag(cmd); err != nil {
		return err
	}
	devs, err := listDevices(cmd, args[0], "", false)
	if err != nil {
		return fmt.Errorf("devices search: %w", err)
	}
	if err := printDevices(cmd, devs); err != nil {
		return fmt.Errorf("devices search: %w", err)
	}
	return nil
}

func devicesAuditAction(cmd *cobra.Command) string {
	if cmd != nil && cmd.Name() == "search" {
		return "devices_search"
	}
	return "devices"
}

func listDevices(cmd *cobra.Command, query, tagFilter string, onlineOnly bool) ([]hbb.Device, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}
	server := resolveServer(cmd, cfg)
	if err := enforcePolicyServer(cmd, server); err != nil {
		return nil, err
	}
	if err := enforcePolicyAPIServer(cmd, cfg.APIServer); err != nil {
		return nil, err
	}
	if err := beginAudit(cmd, AuditEvent{Action: devicesAuditAction(cmd), Server: server}); err != nil {
		return nil, err
	}
	source, err := hbb.NewDeviceSource(cfg)
	if err != nil {
		return nil, fmt.Errorf("address book: %w", err)
	}
	devs, err := source.List()
	if err != nil {
		return nil, err
	}

	for i := range devs {
		if devs[i].Name == "" {
			if p, ok := cfg.Peers[devs[i].ID]; ok && p.Name != "" {
				devs[i].Name = p.Name
			}
		}
	}

	ids := make([]string, 0, len(devs))
	for _, d := range devs {
		ids = append(ids, d.ID)
	}
	allowedIDs, err := filterPolicyPeers(cmd, cfg, ids)
	if err != nil {
		return nil, err
	}
	allowed := make(map[string]bool, len(allowedIDs))
	for _, id := range allowedIDs {
		allowed[id] = true
	}
	online, err := hbb.BatchOnline(server, allowedIDs, getTimeoutFlag(cmd))
	if err != nil {
		return nil, fmt.Errorf("online check: %w", err)
	}

	q := strings.ToLower(query)
	out := make([]hbb.Device, 0, len(devs))
	for _, d := range devs {
		if !allowed[d.ID] {
			continue
		}
		if query != "" && !matchQuery(d, q) {
			continue
		}
		if tagFilter != "" && !hasTagString(d.Tags, tagFilter) {
			continue
		}
		if onlineOnly && !online[d.ID] {
			continue
		}
		d.Online = online[d.ID]
		out = append(out, d)
	}
	return out, nil
}

func resolveServer(cmd *cobra.Command, cfg *config.Config) string {
	if s, _ := cmd.Flags().GetString("server"); s != "" {
		return s
	}
	if s := os.Getenv("RDC_SERVER"); s != "" {
		return s
	}
	if cfg != nil && cfg.Server != "" {
		return cfg.Server
	}
	return hbb.DefaultRendezvousServer
}

func matchQuery(d hbb.Device, q string) bool {
	if strings.Contains(strings.ToLower(d.ID), q) {
		return true
	}
	if strings.Contains(strings.ToLower(d.Name), q) {
		return true
	}
	for _, t := range d.Tags {
		if strings.Contains(strings.ToLower(t), q) {
			return true
		}
	}
	return false
}

// ResolveRef matches tags with EqualFold, so a tag that selects a machine for
// every operational command has to be visible to the listing that finds it.
func hasTagString(tags []string, tag string) bool {
	for _, t := range tags {
		if strings.EqualFold(t, tag) {
			return true
		}
	}
	return false
}

func printDevices(cmd *cobra.Command, devs []hbb.Device) error {
	out := cmd.OutOrStdout()
	if isJSONFlag(cmd) {
		result := devicesJSON{Version: 1, Devices: make([]deviceJSON, 0, len(devs))}
		for _, d := range devs {
			tags := d.Tags
			if tags == nil {
				tags = []string{}
			}
			result.Devices = append(result.Devices, deviceJSON{
				ID:       d.ID,
				Name:     d.Name,
				Tags:     tags,
				Online:   d.Online,
				Platform: d.Platform,
				LastSeen: d.LastSeen,
				Source:   d.Source,
			})
		}
		return json.NewEncoder(out).Encode(result)
	}

	rows := [][]string{{"ID", "NAME", "TAGS", "ONLINE", "PLATFORM", "LAST_SEEN"}}
	for _, d := range devs {
		online := "no"
		if d.Online {
			online = "yes"
		}
		rows = append(rows, []string{d.ID, d.Name, strings.Join(d.Tags, ","), online, d.Platform, d.LastSeen})
	}
	return fprintAligned(out, rows)
}

// fprintAligned pads columns by rune count rather than byte length, so names
// and tags outside ASCII do not shift the table. Runes wider than one cell,
// such as CJK, still occupy more columns than they are credited with.
func fprintAligned(w io.Writer, rows [][]string) error {
	// Cells hold remote text: peer file names, and address-book names, tags and
	// platforms from the API server. Strip control characters before measuring.
	clean := make([][]string, len(rows))
	for i, r := range rows {
		clean[i] = make([]string, len(r))
		for j, c := range r {
			clean[i][j] = hbb.PrintableText(c)
		}
	}
	rows = clean
	columns := 0
	for _, r := range rows {
		if len(r) > columns {
			columns = len(r)
		}
	}
	if columns == 0 {
		return nil
	}
	widths := make([]int, columns)
	for _, r := range rows {
		for i, c := range r {
			if n := utf8.RuneCountInString(c); n > widths[i] {
				widths[i] = n
			}
		}
	}
	var b strings.Builder
	for _, r := range rows {
		// Stop at the last non-empty cell: trailing spaces are invisible noise
		// for grep, diff and copy-paste, and devices often leaves its last
		// columns empty.
		last := len(r) - 1
		for last > 0 && r[last] == "" {
			last--
		}
		for i := 0; i <= last; i++ {
			c := r[i]
			if i > 0 {
				b.WriteString("  ")
			}
			b.WriteString(c)
			if i < last {
				b.WriteString(strings.Repeat(" ", widths[i]-utf8.RuneCountInString(c)))
			}
		}
		b.WriteByte('\n')
	}
	_, err := io.WriteString(w, b.String())
	return err
}
