//go:build !windows

package hbb

import (
	"os"
	"runtime"
)

// machineUUID returns the platform machine identifier RustDesk uses to key
// local secretbox encryption (hbb_common get_uuid), or nil if unavailable.
// The result is used directly as a decryption key, so the helper is resolved by
// absolute path and only on the platform that provides it: a PATH lookup would
// let any writable PATH entry choose the key.
func machineUUID() []byte {
	return machineUUIDFor(runtime.GOOS, runIoreg, os.ReadFile)
}
