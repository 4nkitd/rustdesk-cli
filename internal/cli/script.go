package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"
)

func loadScript(cmd *cobra.Command, file string, args []string, opts *shCommandOptions) (string, error) {
	opts.Interpreter, _ = cmd.Flags().GetString("interpreter")
	if file == "" || (opts.Interpreter != "sh" && opts.Interpreter != "powershell") {
		return "", usageErrorf("--script requires a file or - and --interpreter sh|powershell")
	}
	opts.Args = args
	for _, a := range args {
		if !utf8.ValidString(a) || strings.IndexFunc(a, unicode.IsControl) >= 0 {
			return "", usageErrorf("script arguments must be UTF-8 strings without control characters")
		}
	}
	in := cmd.InOrStdin()
	if file != "-" {
		info, err := os.Lstat(file)
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() {
			return "", usageErrorf("--script requires a regular file")
		}
		f, err := os.Open(file)
		if err != nil {
			return "", err
		}
		defer f.Close()
		opened, err := f.Stat()
		if err != nil || !os.SameFile(info, opened) {
			return "", fmt.Errorf("script file changed during open")
		}
		in = f
	}
	const maxScript = 64 << 10
	data, err := io.ReadAll(io.LimitReader(in, maxScript+1))
	if err != nil {
		return "", err
	}
	if len(data) == 0 || len(data) > maxScript || !utf8.Valid(data) || strings.ContainsRune(string(data), 0) {
		return "", usageErrorf("--script requires nonempty UTF-8 text without NUL, at most 64 KiB")
	}
	return string(data), nil
}
