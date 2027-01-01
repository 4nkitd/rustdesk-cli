package hbb

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

// machineUUID returns the machine identifier RustDesk uses to key local
// secretbox encryption (hbb_common get_uuid), or nil if unavailable. It mirrors
// the machine_uid crate, which reads the native 64-bit registry view.
func machineUUID() []byte {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return nil
	}
	defer key.Close()
	guid, _, err := key.GetStringValue("MachineGuid")
	if err != nil {
		return nil
	}
	if guid = strings.TrimSpace(guid); guid == "" {
		return nil
	}
	return []byte(guid)
}
