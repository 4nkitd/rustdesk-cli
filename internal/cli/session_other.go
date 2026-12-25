//go:build !unix && !windows

package cli

import "errors"

func sessionDirectory() (string, error) {
	return "", errors.New("private local sockets are unsupported on this platform")
}
