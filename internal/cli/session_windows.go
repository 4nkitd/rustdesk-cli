package cli

import (
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

func sessionDirectory() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".rdipc")
	ptr, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return "", err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	sid := user.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;OICI;FA;;;" + sid + ")")
	if err != nil {
		return "", err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	if err := windows.CreateDirectory(ptr, &sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return "", err
	}
	attrs, err := windows.GetFileAttributes(ptr)
	if err != nil {
		return "", err
	}
	actual, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	if attrs&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != windows.FILE_ATTRIBUTE_DIRECTORY || actual.String() == "" || actual.String() != sd.String() {
		return "", errors.New("session directory requires a private user-only ACL")
	}
	if !fitsUnixSocket(dir) {
		var buf [windows.MAX_PATH]uint16
		n, err := windows.GetShortPathName(ptr, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 || n >= uint32(len(buf)) || !fitsUnixSocket(windows.UTF16ToString(buf[:n])) {
			return "", errors.New("private session socket exceeds Windows AF_UNIX path limit")
		}
		return windows.UTF16ToString(buf[:n]), nil
	}
	return dir, nil
}

func fitsUnixSocket(dir string) bool { return len(dir)+1+localEncoding.EncodedLen(16) <= 107 }
