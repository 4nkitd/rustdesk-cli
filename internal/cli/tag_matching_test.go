package cli

import (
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
