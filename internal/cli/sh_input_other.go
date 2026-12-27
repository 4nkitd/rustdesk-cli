//go:build !unix

package cli

import (
	"context"
	"io"
	"os"

	"golang.org/x/term"
)

func copyShInput(ctx context.Context, input *os.File, output io.Writer) error {
	return copyShConsole(ctx, input, term.IsTerminal(int(input.Fd())), output)
}

func copyShConsole(ctx context.Context, input io.Reader, console bool, output io.Writer) error {
	buf := make([]byte, 1024)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := input.Read(buf)
		if console && n == 0 && err == io.EOF {
			// os.File reports Ctrl+Z on a Windows console as EOF. In raw mode it
			// is a keystroke, and the next read continues after it.
			buf[0], n, err = 0x1a, 1, nil
		}
		if n > 0 {
			written, werr := output.Write(buf[:n])
			if werr != nil {
				return werr
			}
			if written != n {
				return io.ErrShortWrite
			}
		}
		if err != nil {
			return err
		}
	}
}
