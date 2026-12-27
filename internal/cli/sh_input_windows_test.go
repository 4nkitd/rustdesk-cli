package cli

import (
	"bytes"
	"context"
	"io"
	"testing"
)

type consoleRead struct {
	data string
	err  error
}

type consoleReads []consoleRead

func (r *consoleReads) Read(p []byte) (int, error) {
	if len(*r) == 0 {
		return 0, io.ErrClosedPipe
	}
	next := (*r)[0]
	*r = (*r)[1:]
	return copy(p, next.data), next.err
}

func TestShConsoleForwardsCtrlZ(t *testing.T) {
	for _, tc := range []struct {
		console bool
		want    string
		err     error
	}{
		{true, "a\x1ab", io.ErrClosedPipe},
		{false, "a", io.EOF},
	} {
		var out bytes.Buffer
		reads := &consoleReads{{"a", nil}, {"", io.EOF}, {"b", nil}}
		err := copyShConsole(context.Background(), reads, tc.console, &out)
		if out.String() != tc.want || err != tc.err {
			t.Errorf("console=%v: forwarded %q, err %v; want %q, %v", tc.console, out.String(), err, tc.want, tc.err)
		}
	}
}
