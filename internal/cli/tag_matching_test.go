package cli

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/4nkitd/rustdesk-cli/internal/config"
	"github.com/4nkitd/rustdesk-cli/internal/hbb"
)

// A tag that selects a machine for every operational command must also be
// found by the command whose job is to list machines by tag. ResolveRef and
// devices search both fold case; --tag was the only matcher that did not, so
// `rdcli ping prod` worked while `rdcli devices --tag prod` showed nothing.
func TestTagFilterAgreesWithReferenceResolution(t *testing.T) {
	const stored = "Prod"
	cfg := &config.Config{
		Peers: map[string]config.Peer{"111111111": {}},
		Tags:  map[string][]string{"111111111": {stored}},
	}
	device := hbb.Device{ID: "111111111", Tags: []string{stored}}
	for _, ref := range []string{"Prod", "prod", "PROD", "pRoD"} {
		id, _, err := ResolveRef(cfg, ref)
		if err != nil || id != "111111111" {
			t.Fatalf("ResolveRef(%q) = %q, %v; want the tagged peer", ref, id, err)
		}
		if !matchQuery(device, "prod") {
			t.Fatalf("devices search no longer finds %q", stored)
		}
		if !hasTagString(device.Tags, ref) {
			t.Errorf("devices --tag %q does not match stored tag %q, but %q resolves to the device", ref, stored, ref)
		}
	}
	if hasTagString(device.Tags, "staging") {
		t.Error("--tag staging matched an unrelated tag")
	}
}

// tag rm compares exactly, so `tag rm <id> PROD` leaves "Prod" in place. It
// must not claim it removed something it did not.
func TestTagRemoveReportsWhatHappened(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RDC_CONFIG", filepath.Join(dir, "config.toml"))
	t.Setenv("HOME", dir)
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg.AddTag("123456789", "Prod")
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		root := NewRootCmd()
		root.SetOut(&out)
		root.SetErr(io.Discard)
		root.SetArgs(append([]string{"tag", "rm"}, args...))
		if err := root.Execute(); err != nil {
			t.Fatalf("tag rm %v: %v", args, err)
		}
		return out.String()
	}
	if got := run("123456789", "PROD"); !strings.Contains(got, `no tag "PROD"`) || !strings.Contains(got, `"Prod"`) {
		t.Errorf("case mismatch output = %q, want it to say nothing was removed and name the stored tag", got)
	}
	if cfg, _ := config.Load(); len(cfg.TagsFor("123456789")) != 1 {
		t.Fatalf("a case-mismatched rm changed the stored tags: %v", cfg.TagsFor("123456789"))
	}
	if got := run("123456789", "absent"); !strings.Contains(got, `no tag "absent"`) {
		t.Errorf("absent tag output = %q", got)
	}
	if got := run("123456789", "Prod"); got != "removed tag \"Prod\" from 123456789\n" {
		t.Errorf("exact removal output = %q", got)
	}
}
