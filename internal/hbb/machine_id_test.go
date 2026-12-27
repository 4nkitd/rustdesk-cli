package hbb

import (
	"bytes"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/crypto/nacl/secretbox"
)

// machineUUID feeds a secretbox key. Resolving its helper through PATH would
// let any writable PATH entry supply that key, so the lookup must be absolute.
func TestMachineUUIDIgnoresPATHShadowing(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skipf("ioreg lookup is darwin-only; GOOS=%s", runtime.GOOS)
	}

	real := machineUUID()
	if len(real) == 0 {
		t.Skip("no machine identifier available on this host")
	}

	dir := t.TempDir()
	script := filepath.Join(dir, "ioreg")
	body := "#!/bin/sh\necho '    \"IOPlatformUUID\" = \"ATTACKER-CONTROLLED-UUID\"'\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)

	if got, err := exec.LookPath("ioreg"); err != nil || got != script {
		t.Fatalf("PATH shadowing not in effect: LookPath=%q err=%v", got, err)
	}

	got := machineUUID()
	if string(got) == "ATTACKER-CONTROLLED-UUID" {
		t.Fatal("machineUUID used the PATH-shadowed helper")
	}
	if string(got) != string(real) {
		t.Fatalf("machineUUID changed under a hostile PATH: got %q, want %q", got, real)
	}
}

func TestMachineUUIDIsPlatformGated(t *testing.T) {
	ioreg := func() ([]byte, error) {
		return []byte(`    "IOPlatformUUID" = "MAC-UUID"`), nil
	}
	readFile := func(p string) ([]byte, error) {
		return []byte("linux-" + filepath.Base(p)), nil
	}
	for _, goos := range []string{"windows", "freebsd", "openbsd", "plan9", "js", ""} {
		if got := machineUUIDFor(goos, ioreg, readFile); got != nil {
			t.Errorf("machineUUIDFor(%q) = %q, want nil", goos, got)
		}
	}
	if got := machineUUIDFor("darwin", ioreg, readFile); string(got) != "MAC-UUID" {
		t.Errorf("darwin = %q, want MAC-UUID", got)
	}
	if got := machineUUIDFor("linux", ioreg, readFile); string(got) != "linux-machine-id" {
		t.Errorf("linux = %q", got)
	}
}

// RustDesk reaches get_uuid through the machine_uid crate, which reads
// /var/lib/dbus/machine-id first and only falls back to /etc/machine-id. The
// two differ on cloned VMs and in containers, and the wrong one yields a key
// that cannot decrypt GUI-stored passwords.
func TestMachineUUIDPrefersDbusMachineID(t *testing.T) {
	var read []string
	readFile := func(p string) ([]byte, error) {
		read = append(read, p)
		switch p {
		case "/var/lib/dbus/machine-id":
			return []byte("dbus-id\n"), nil
		case "/etc/machine-id":
			return []byte("etc-id\n"), nil
		}
		return nil, os.ErrNotExist
	}
	got := machineUUIDFor("linux", nil, readFile)
	if string(got) != "dbus-id" {
		t.Fatalf("machineUUIDFor(linux) = %q, want %q (read order: %v)", got, "dbus-id", read)
	}
	if len(read) == 0 || read[0] != "/var/lib/dbus/machine-id" {
		t.Fatalf("read order = %v, want /var/lib/dbus/machine-id first", read)
	}
}

func TestMachineUUIDFallsBackToEtcMachineID(t *testing.T) {
	readFile := func(p string) ([]byte, error) {
		if p == "/etc/machine-id" {
			return []byte("  etc-id  \n"), nil
		}
		return nil, os.ErrNotExist
	}
	if got := machineUUIDFor("linux", nil, readFile); string(got) != "etc-id" {
		t.Fatalf("got %q, want etc-id", got)
	}

	// An empty or whitespace-only file must not win over a later real one.
	blank := func(p string) ([]byte, error) {
		if p == "/var/lib/dbus/machine-id" {
			return []byte("   \n"), nil
		}
		return []byte("etc-id"), nil
	}
	if got := machineUUIDFor("linux", nil, blank); string(got) != "etc-id" {
		t.Fatalf("blank dbus file won: got %q, want etc-id", got)
	}

	missing := func(string) ([]byte, error) { return nil, os.ErrNotExist }
	if got := machineUUIDFor("linux", nil, missing); got != nil {
		t.Fatalf("got %q, want nil when no file exists", got)
	}
}

func TestMachineUUIDDarwinIoregFailure(t *testing.T) {
	failing := func() ([]byte, error) { return nil, os.ErrNotExist }
	if got := machineUUIDFor("darwin", failing, os.ReadFile); got != nil {
		t.Fatalf("got %q, want nil when ioreg fails", got)
	}
	// darwin must not read the linux machine-id files as a fallback.
	noUUID := func() ([]byte, error) { return []byte("no uuid here\n"), nil }
	if got := machineUUIDFor("darwin", noUUID, func(string) ([]byte, error) {
		return []byte("linux-id"), nil
	}); got != nil {
		t.Fatalf("darwin fell back to a machine-id file: %q", got)
	}
}

// A nil machine identifier must not be silently accepted as an all-zero key.
func TestDecryptH1BlobRejectsEmptyMachineID(t *testing.T) {
	if _, err := decryptH1Blob("00AAAA", nil); err == nil {
		t.Fatal("expected error for empty machine id")
	}
	if _, err := decryptH1Blob("00", []byte("some-machine-id")); err == nil {
		t.Fatal("expected error for empty payload")
	}
}

func TestDecryptH1BlobFormats(t *testing.T) {
	id := []byte("some-machine-id")
	var key [32]byte
	copy(key[:], id)
	h1 := bytes.Repeat([]byte{7}, 32)
	nonce := [24]byte{1, 2, 3}
	legacy := secretbox.Seal(nil, h1, new([24]byte), &key)
	current := secretbox.Seal(append([]byte{1}, nonce[:]...), h1, &nonce, &key)
	// A legacy blob can start with the current format's marker byte.
	collision := legacy
	for i := byte(0); collision[0] != 1; i++ {
		h1 := append([]byte{i}, h1[1:]...)
		if collision = secretbox.Seal(nil, h1, new([24]byte), &key); i == 255 {
			t.Skip("no legacy blob with the marker byte")
		}
	}
	for name, tc := range map[string]struct {
		payload []byte
		ok      bool
	}{
		"current":            {current, true},
		"before 1.4.7":       {legacy, true},
		"ambiguous marker":   {collision, true},
		"tampered current":   {append(bytes.Clone(current[:len(current)-1]), current[len(current)-1]^1), false},
		"tampered legacy":    {append(bytes.Clone(legacy[:len(legacy)-1]), legacy[len(legacy)-1]^1), false},
		"shorter than a MAC": {legacy[:10], false},
	} {
		got, err := decryptH1Blob("00"+base64.StdEncoding.EncodeToString(tc.payload), id)
		if (err == nil) != tc.ok || tc.ok && len(got) != 32 {
			t.Errorf("%s: %d bytes, err %v", name, len(got), err)
		}
	}
	if _, err := decryptH1Blob("00"+base64.StdEncoding.EncodeToString(current), []byte("other-machine")); err == nil {
		t.Error("blob from another machine was accepted")
	}
}
