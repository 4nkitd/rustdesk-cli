package hbb

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"unicode"
)

type peerErrorState struct {
	mu       sync.Mutex
	captured bool
	secrets  []string
}

func peerTextWithoutControls(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, text)
}

func (c *Conn) capturePeerSecrets() []string {
	c.peerErrors.mu.Lock()
	defer c.peerErrors.mu.Unlock()
	c.capturePeerSecretsLocked()
	return c.peerErrors.secrets
}

func (c *Conn) capturePeerSecretsLocked() {
	if c.peerErrors.captured {
		return
	}
	c.peerErrors.secrets = dialSecretForms(c.opts)
	for i, value := range c.peerErrors.secrets {
		c.peerErrors.secrets[i] = peerTextWithoutControls(value)
	}
	c.peerErrors.captured = true
}

func (c *Conn) addPeerSecretToken(token []byte) {
	if len(token) != trustedDeviceTokenBytes {
		return
	}
	c.peerErrors.mu.Lock()
	defer c.peerErrors.mu.Unlock()
	c.capturePeerSecretsLocked()
	seen := make(map[string]struct{}, len(c.peerErrors.secrets)+4)
	for _, existing := range c.peerErrors.secrets {
		seen[existing] = struct{}{}
	}
	for _, form := range trustedDeviceTokenSecretForms(token) {
		form = peerTextWithoutControls(form)
		if form == "" {
			continue
		}
		if _, ok := seen[form]; ok {
			continue
		}
		seen[form] = struct{}{}
		c.peerErrors.secrets = append(c.peerErrors.secrets, form)
	}
}

func (c *Conn) PeerText(text string) string {
	secrets := c.capturePeerSecrets()
	return sanitizePeerText(text, secrets...)
}

// sanitizePeerText is PeerText for text that arrives before a Conn exists,
// such as rendezvous and relay replies.
func sanitizePeerText(text string, secrets ...string) string {
	secrets = slices.Clone(secrets)
	for i, secret := range secrets {
		secrets[i] = peerTextWithoutControls(secret)
	}
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	text = peerTextWithoutControls(text)
	for _, secret := range secrets {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "[redacted]")
		}
	}
	// Markers or joined fragments must not reproduce a submitted credential.
	for {
		before := text
		for _, secret := range secrets {
			if secret != "" {
				text = strings.ReplaceAll(text, secret, "")
			}
		}
		if text == before {
			return text
		}
	}
}

func (c *Conn) PeerError(text string) error {
	secrets := c.capturePeerSecrets()
	return peerReason(text, secrets...)
}

// peerReason is sanitizePeerText for text that becomes an error on its own. A
// reason made only of control characters sanitises to "", which would print as
// a blank line.
func peerReason(text string, secrets ...string) error {
	if text = sanitizePeerText(text, secrets...); strings.TrimSpace(text) == "" {
		text = "remote gave no printable reason"
	}
	return errors.New(text)
}

// PrintableText makes remote-supplied text safe for a terminal table by
// replacing each control character with U+FFFD. Deleting them, as PeerText
// does for messages, would make different names print the same.
func PrintableText(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return unicode.ReplacementChar
		}
		return r
	}, text)
}
