package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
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

func runTagAdd(cmd *cobra.Command, args []string) error {
	if len(args) != 2 {
		return usageErrorf("usage: rdcli tag add <id> <tag>")
	}
	ref, tag := args[0], args[1]
	if err := validateTag(tag); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "tag add: %v\n", err)
		os.Exit(1)
		return nil
	}
	id, _, err := ResolveRef(cfg, ref)
	if err != nil {
		return fmt.Errorf("tag add: %w", err)
	}
	src, err := hbb.NewDeviceSource(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tag add: %v\n", err)
		os.Exit(1)
		return nil
	}
	if err := src.AddTag(id, tag); err != nil {
		fmt.Fprintf(os.Stderr, "tag add: %v\n", err)
		os.Exit(1)
		return nil
	}
	fmt.Printf("added tag %q to %s\n", tag, id)
	return nil
}

func runTagRm(cmd *cobra.Command, args []string) error {
	if len(args) != 2 {
		return usageErrorf("usage: rdcli tag rm <id> <tag>")
	}
	ref, tag := args[0], args[1]
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "tag rm: %v\n", err)
		os.Exit(1)
		return nil
	}
	id, _, err := ResolveRef(cfg, ref)
	if err != nil {
		return fmt.Errorf("tag rm: %w", err)
	}
	src, err := hbb.NewDeviceSource(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tag rm: %v\n", err)
		os.Exit(1)
		return nil
	}
	had := slices.Contains(src.Tags(id), tag)
	if err := src.RemoveTag(id, tag); err != nil {
		fmt.Fprintf(os.Stderr, "tag rm: %v\n", err)
		os.Exit(1)
		return nil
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

func runTagLs(cmd *cobra.Command, args []string) error {
	if len(args) > 1 {
		return usageErrorf("usage: rdcli tag ls [id]")
	}
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "tag ls: %v\n", err)
		os.Exit(1)
		return nil
	}
	var id string
	if len(args) == 1 {
		id, _, err = ResolveRef(cfg, args[0])
		if err != nil {
			return fmt.Errorf("tag ls: %w", err)
		}
	}
	src, err := hbb.NewDeviceSource(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tag ls: %v\n", err)
		os.Exit(1)
		return nil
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
		fmt.Fprintf(os.Stderr, "tag ls: %v\n", err)
		os.Exit(1)
		return nil
	}
	all := map[string][]string{}
	for _, d := range devs {
		tags := sortedCopy(src.Tags(d.ID))
		if len(tags) > 0 {
			all[d.ID] = tags
		}
	}
	if isJSONFlag(cmd) {
		return wrote(printJSONTags(cmd.OutOrStdout(), all))
	}
	ids := make([]string, 0, len(all))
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
