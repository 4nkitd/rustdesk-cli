package cli

import (
	"strings"
	"testing"
)

func TestWindowsSocketLength(t *testing.T) {
	root := strings.Repeat("a", 107-1-len(localID()))
	if !fitsUnixSocket(root) || fitsUnixSocket(root+"a") {
		t.Fatal("incorrect AF_UNIX byte limit")
	}
}
