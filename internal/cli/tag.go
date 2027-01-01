package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/4nkitd/rustdesk-cli/internal/config"
	"github.com/4nkitd/rustdesk-cli/internal/hbb"

	"github.com/spf13/cobra"
)

func newTagCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tag",
		Short: "tag management",
	}

	addCmd := &cobra.Command{
		Use:   "add <id> <tag>",
		Short: "add tag to device",
		RunE:  runTagAdd,
	}
	rmCmd := &cobra.Command{
		Use:   "rm <id> <tag>",
		Short: "remove tag from device",
		RunE:  runTagRm,
	}
	lsCmd := &cobra.Command{
		Use:   "ls [id]",
		Short: "list tags",
		RunE:  runTagLs,
	}
	cmd.AddCommand(addCmd, rmCmd, lsCmd)
	return cmd
}

func runTagAdd(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	var peerID string
	defer func() {
		err = finishAudit(cmd, started, AuditEvent{Action: "tag_add", PeerID: peerID, Server: getServerFlag(cmd)}, err)
	}()
	if len(args) != 2 {
		return usageErrorf("usage: rdcli tag add <id> <tag>")
	}
	if err := rejectTrustDeviceFlag(cmd); err != nil {
		return err
	}
	if err := enforcePolicyOperation(cmd, "config_write"); err != nil {
		return err
	}
	ref, tag := args[0], args[1]
	if err := validateTag(tag); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("tag add: %w", err)
	}
	id, _, err := ResolveRef(cfg, ref)
	if err != nil {
		return fmt.Errorf("tag add: %w", err)
	}
	peerID = id
	if err := enforcePolicyTarget(cmd, cfg, id, getServerFlag(cmd)); err != nil {
		return err
	}
	if err := enforcePolicyAPIServer(cmd, cfg.APIServer); err != nil {
		return err
	}
	if err := beginAudit(cmd, AuditEvent{Action: "tag_add", PeerID: peerID, Server: getServerFlag(cmd)}); err != nil {
		return err
	}
	src, err := hbb.NewDeviceSource(cfg)
	if err != nil {
		return fmt.Errorf("tag add: %w", err)
	}
	if err := src.AddTag(id, tag); err != nil {
		return fmt.Errorf("tag add: %w", err)
	}
	fmt.Printf("added tag %q to %s\n", tag, id)
	return nil
}

func runTagRm(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	var peerID string
	defer func() {
		err = finishAudit(cmd, started, AuditEvent{Action: "tag_rm", PeerID: peerID, Server: getServerFlag(cmd)}, err)
	}()
	if len(args) != 2 {
		return usageErrorf("usage: rdcli tag rm <id> <tag>")
	}
	if err := rejectTrustDeviceFlag(cmd); err != nil {
		return err
	}
	if err := enforcePolicyOperation(cmd, "config_write"); err != nil {
		return err
	}
	ref, tag := args[0], args[1]
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("tag rm: %w", err)
	}
	id, _, err := ResolveRef(cfg, ref)
	if err != nil {
		return fmt.Errorf("tag rm: %w", err)
	}
	peerID = id
	if err := enforcePolicyTarget(cmd, cfg, id, getServerFlag(cmd)); err != nil {
		return err
	}
	if err := enforcePolicyAPIServer(cmd, cfg.APIServer); err != nil {
		return err
	}
	if err := beginAudit(cmd, AuditEvent{Action: "tag_rm", PeerID: peerID, Server: getServerFlag(cmd)}); err != nil {
		return err
	}
	src, err := hbb.NewDeviceSource(cfg)
	if err != nil {
		return fmt.Errorf("tag rm: %w", err)
	}
	had := slices.Contains(src.Tags(id), tag)
	if err := src.RemoveTag(id, tag); err != nil {
		return fmt.Errorf("tag rm: %w", err)
	}
	out := cmd.OutOrStdout()
	if had {
		fmt.Fprintf(out, "removed tag %q from %s\n", tag, id)
		return nil
	}
	// Removal compares exactly while lookups fold case, so name the stored
	// spelling instead of implying the tag is gone.
	for _, stored := range src.Tags(id) {
		if strings.EqualFold(stored, tag) {
			fmt.Fprintf(out, "no tag %q on %s; it has %q\n", tag, id, stored)
			return nil
		}
	}
	fmt.Fprintf(out, "no tag %q on %s\n", tag, id)
	return nil
}

func runTagLs(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	var peerID string
	server := ""
	defer func() {
		if server == "" {
			server = getServerFlag(cmd)
		}
		err = finishAudit(cmd, started, AuditEvent{Action: "tag_ls", PeerID: peerID, Server: server}, err)
	}()
	if len(args) > 1 {
		return usageErrorf("usage: rdcli tag ls [id]")
	}
	if err := rejectTrustDeviceFlag(cmd); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("tag ls: %w", err)
	}
	server = resolveServer(cmd, cfg)
	if err := enforcePolicyServer(cmd, server); err != nil {
		return fmt.Errorf("tag ls: %w", err)
	}
	if err := enforcePolicyAPIServer(cmd, cfg.APIServer); err != nil {
		return fmt.Errorf("tag ls: %w", err)
	}
	var id string
	if len(args) == 1 {
		id, _, err = ResolveRef(cfg, args[0])
		if err != nil {
			return fmt.Errorf("tag ls: %w", err)
		}
		peerID = id
		if err := enforcePolicyTarget(cmd, cfg, id, server); err != nil {
			return fmt.Errorf("tag ls: %w", err)
		}
	}
	if err := beginAudit(cmd, AuditEvent{Action: "tag_ls", PeerID: peerID, Server: server}); err != nil {
		return fmt.Errorf("tag ls: %w", err)
	}
	src, err := hbb.NewDeviceSource(cfg)
	if err != nil {
		return fmt.Errorf("tag ls: %w", err)
	}
	wrote := func(err error) error {
		if err != nil {
			return fmt.Errorf("tag ls: %w", err)
		}
		return nil
	}
	if len(args) == 1 {
		tags := sortedCopy(src.Tags(id))
		if isJSONFlag(cmd) {
			return wrote(printJSONTags(cmd.OutOrStdout(), map[string][]string{id: tags}))
		}
		_, err := fmt.Fprintln(cmd.OutOrStdout(), hbb.PrintableText(strings.Join(tags, ",")))
		return wrote(err)
	}
	devs, err := src.List()
	if err != nil {
		return fmt.Errorf("tag ls: %w", err)
	}
	ids := make([]string, 0, len(devs))
	for _, d := range devs {
		ids = append(ids, d.ID)
	}
	allowedIDs, err := filterPolicyPeers(cmd, cfg, ids)
	if err != nil {
		return fmt.Errorf("tag ls: %w", err)
	}
	all := map[string][]string{}
	for _, deviceID := range allowedIDs {
		tags := sortedCopy(src.Tags(deviceID))
		if len(tags) > 0 {
			all[deviceID] = tags
		}
	}
	if isJSONFlag(cmd) {
		return wrote(printJSONTags(cmd.OutOrStdout(), all))
	}
	ids = make([]string, 0, len(all))
	for id := range all {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var b strings.Builder
	for _, id := range ids {
		fmt.Fprintf(&b, "%s: %s\n", hbb.PrintableText(id), hbb.PrintableText(strings.Join(all[id], ",")))
	}
	if b.Len() == 0 {
		return nil
	}
	_, err = io.WriteString(cmd.OutOrStdout(), b.String())
	return wrote(err)
}

// A tag that ResolveRef can never match is write-only: it selects nothing and
// still occupies the stored list and every listing. Removal stays unvalidated
// so an entry an older build or a hand-edited config already stored can go.
func validateTag(tag string) error {
	if strings.TrimSpace(tag) == "" {
		return usageErrorf("tag must not be empty or whitespace only")
	}
	if strings.IndexFunc(tag, unicode.IsControl) >= 0 {
		return usageErrorf("tag must not contain control characters")
	}
	return nil
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	if out == nil {
		out = []string{}
	}
	return out
}

type tagsJSON struct {
	Version int                 `json:"version"`
	Tags    map[string][]string `json:"tags"`
}

func printJSONTags(w io.Writer, tags map[string][]string) error {
	for id, t := range tags {
		if t == nil {
			tags[id] = []string{}
		}
	}
	return json.NewEncoder(w).Encode(tagsJSON{Version: 1, Tags: tags})
}
