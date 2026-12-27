package hbb

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"golang.org/x/crypto/nacl/secretbox"
)

// Without the machine identifier a password imported from the desktop app is
// hashed as if the blob itself were the password, and the peer rejects it.
func TestWindowsDecryptsGUIPasswordBlob(t *testing.T) {
	id := machineUUID()
	if len(id) == 0 {
		t.Fatal("MachineGuid not found")
	}
	var key [32]byte
	copy(key[:], id)
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	h1 := bytes.Repeat([]byte{7}, 32)
	payload := secretbox.Seal(append([]byte{1}, nonce[:]...), h1, &nonce, &key)
	blob := "00" + base64.StdEncoding.EncodeToString(payload)
	if got := h1ForPassword(blob, "salt"); !bytes.Equal(got, h1) {
		t.Fatal("GUI password blob was not decrypted")
	}
}
