package cli

import (
	"errors"
	"testing"

	"github.com/4nkitd/rustdesk-cli/internal/config"
)

// README reserves exit 1 for runtime, auth and network failure and exit 2 for
// usage errors. Every ResolveRef rejection is a permanent, caller-fixable
// argument problem, so a script that retries on 1 must never see one.
func TestResolveRefRejectionsAreUsageErrors(t *testing.T) {
	cfg := &config.Config{
		Peers: map[string]config.Peer{
			"111111111": {Name: "shared-name"},
			"222222222": {Name: "shared-name"},
			"":          {Name: "nameless"},
		},
		Tags: map[string][]string{"": {"orphan"}},
	}
	for _, tc := range []struct {
		name string
		ref  string
	}{
		{"empty", ""},
		{"whitespace", "   "},
		{"ambiguous", "shared-name"},
		{"empty configured id", "orphan"},
		{"unknown", "no-such-machine-reference"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := ResolveRef(cfg, tc.ref)
			if err == nil {
				t.Fatalf("ResolveRef(%q) succeeded", tc.ref)
			}
			var usage *UsageError
			if !errors.As(err, &usage) {
				t.Fatalf("ResolveRef(%q) = %v (%T); want a UsageError so the CLI exits 2", tc.ref, err, err)
			}
		})
	}
}

// Tags that ResolveRef can never match are write-only: they cannot select a
// machine, and they still occupy the stored list and every listing.
func TestTagAddRejectsUnusableTags(t *testing.T) {
	for _, tag := range []string{"", " ", "\t", "\n", "  \t ", "a\tb", "x\x1b[2J", "del\x7f", "c1\u0085"} {
		if err := validateTag(tag); err == nil {
			t.Errorf("accepted unusable tag %q", tag)
		} else {
			var usage *UsageError
			if !errors.As(err, &usage) {
				t.Errorf("validateTag(%q) = %v (%T); want a UsageError", tag, err, err)
			}
		}
	}
	for _, tag := range []string{"prod", "team:a", "eu-west", "a,b", "x#y", " padded "} {
		if err := validateTag(tag); err != nil {
			t.Errorf("rejected usable tag %q: %v", tag, err)
		}
	}
}
