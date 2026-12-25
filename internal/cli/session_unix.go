//go:build unix

package cli

import (
	"crypto/sha256"
	"fmt"
	"os"
	"syscall"
)

func sessionDirectory() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := fmt.Sprintf("/tmp/rdcli-%d-%.8x", os.Geteuid(), sha256.Sum256([]byte(home)))
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return "", err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() || !info.IsDir() || info.Mode().Perm() != 0700 {
		return "", fmt.Errorf("session directory is not private and owned by this user")
	}
	return dir, nil
}
