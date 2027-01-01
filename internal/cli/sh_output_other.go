//go:build !windows

package cli

import "os"

func prepareShOutput(*os.File) (restore func()) { return func() {} }
