package hbb

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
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
	switch runtime.GOOS {
	case "darwin", "linux":
		// Both branches may legitimately return a value or nil.
	default:
		if got := machineUUID(); got != nil {
			t.Fatalf("machineUUID on %s = %q, want nil", runtime.GOOS, got)
		}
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
